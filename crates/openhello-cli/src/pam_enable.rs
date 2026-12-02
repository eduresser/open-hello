use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const PAM_USAGE: &str = "usage: openhello-cli pam <enable [service...] | disable [service...] | status | migrate | upgrade> [--root DIR] [--arg flag|key=value]...";

const MODULE: &str = "pam_openhello.so";
const CAPTURE_ARG: &str = "capture";
const LEGACY_SERVICES_PATH: &str = "/etc/openhello/pam-services";
const LEGACY_SERVICES_HEADER: &str = "# Services where pam_openhello may use the camera";
const FALLBACK: &str =
    "per-service fallback: sudo openhello-cli pam enable <service>... (one service per file in /etc/pam.d)";
const COMMON_STACKS: &[&str] = &[
    "common-auth",
    "system-auth",
    "password-auth",
    "common-account",
    "common-session",
    "common-password",
    "system-login",
    "postlogin",
];
const OLD_STACK_FILES: &[&str] = &["sudo-openhello", "openhello-lockscreen"];
const OLD_INCLUDES: &[&str] = &["sudo-openhello", "openhello-lockscreen"];
const BACKUP_SUFFIX: &str = ".openhello.bak";
const WRAPPER_HEADER: &str =
    "# open-hello wrapper: `openhello-cli pam disable` restores the symlink to";

#[derive(Debug)]
pub struct PamFailure {
    pub code: u8,
    pub message: String,
}

fn usage(message: impl Into<String>) -> PamFailure {
    PamFailure {
        code: 2,
        message: format!("{}\n{PAM_USAGE}", message.into()),
    }
}

fn failed(message: impl Into<String>) -> PamFailure {
    PamFailure {
        code: 3,
        message: message.into(),
    }
}

#[derive(Debug, PartialEq)]
enum Action {
    Enable,
    Disable,
    Status,
    Migrate,
    Upgrade,
}

struct Request {
    action: Action,
    root: Option<PathBuf>,
    module_args: Vec<String>,
    services: Vec<String>,
}

struct Dirs {
    root: PathBuf,
    etc: PathBuf,
    vendor: PathBuf,
}

fn parse(args: &[String]) -> Result<Request, PamFailure> {
    let mut iter = args.iter();
    let action = match iter.next().map(String::as_str) {
        Some("enable") => Action::Enable,
        Some("disable") => Action::Disable,
        Some("status") => Action::Status,
        Some("migrate") => Action::Migrate,
        Some("upgrade") => Action::Upgrade,
        Some(other) => return Err(usage(format!("unknown pam command `{other}`"))),
        None => return Err(usage("a pam command is required")),
    };
    let mut root = None;
    let mut module_args = Vec::new();
    let mut services = Vec::new();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--root" => {
                root = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| usage("--root needs a directory"))?,
                ))
            }
            "--arg" => {
                let pair = iter
                    .next()
                    .ok_or_else(|| usage("--arg needs a flag or key=value"))?;
                validate_module_arg(pair)?;
                module_args.push(pair.clone());
            }
            flag if flag.starts_with("--") => {
                return Err(usage(format!("unexpected option `{flag}`")))
            }
            name => services.push(name.to_string()),
        }
    }
    if matches!(action, Action::Status | Action::Migrate | Action::Upgrade) && !services.is_empty() {
        return Err(usage("this command takes no service names"));
    }
    Ok(Request {
        action,
        root,
        module_args,
        services,
    })
}

fn validate_module_arg(pair: &str) -> Result<(), PamFailure> {
    let keyed = pair.split_once('=').is_some_and(|(key, _)| !key.is_empty());
    let flag = !pair.is_empty()
        && pair
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    let well_formed = (keyed || flag) && !pair.chars().any(|c| c.is_whitespace() || c.is_control());
    if well_formed {
        Ok(())
    } else {
        Err(usage(format!(
            "module argument `{pair}` must be a flag or key=value, without spaces"
        )))
    }
}

fn validate_service(name: &str) -> Result<(), String> {
    let valid_chars = name
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if name.is_empty() || name.starts_with('.') || !valid_chars {
        return Err(format!(
            "`{name}` is not a valid service name (only a-z, 0-9, `.`, `_`, `-`; no `/`)"
        ));
    }
    if COMMON_STACKS.contains(&name) {
        return Err(format!("`{name}` is a shared stack; shared stacks are never edited, enable the services that include it instead"));
    }
    Ok(())
}

pub fn run(args: &[String], out: &mut dyn Write) -> Result<(), PamFailure> {
    let request = parse(args)?;
    let injected = request.root.is_some();
    let root = request.root.clone().unwrap_or_else(|| PathBuf::from("/"));
    let dirs = Dirs {
        etc: root.join("etc/pam.d"),
        vendor: root.join("usr/lib/pam.d"),
        root,
    };
    if request.action != Action::Status && !injected && unsafe { libc::geteuid() } != 0 {
        return Err(failed("changing /etc/pam.d requires root; run with sudo"));
    }
    let mut say = |text: String| {
        let _ = writeln!(out, "{text}");
    };
    match request.action {
        Action::Status => status(&dirs, &mut say).map_err(failed),
        Action::Migrate => migrate(&dirs, &mut say).map(|_| ()).map_err(failed),
        Action::Upgrade => upgrade_common(&dirs, &mut say).map_err(failed),
        Action::Enable | Action::Disable => {
            if request.action == Action::Enable {
                migrate(&dirs, &mut say).map_err(failed)?;
            }
            if request.services.is_empty() {
                let result = match request.action {
                    Action::Enable => enable_common(&dirs, &request.module_args, &mut say),
                    _ => disable_everywhere(&dirs, &mut say),
                };
                return result.map_err(failed);
            }
            let mut problems = Vec::new();
            for service in &request.services {
                let outcome = validate_service(service).and_then(|_| match request.action {
                    Action::Enable => enable_one(&dirs, service, &request.module_args),
                    _ => disable_one(&dirs, service),
                });
                match outcome {
                    Ok(message) => say(message),
                    Err(problem) => problems.push(format!("{service}: {problem}")),
                }
            }
            if problems.is_empty() {
                Ok(())
            } else {
                Err(failed(problems.join("\n")))
            }
        }
    }
}

fn first_token(line: &str) -> Option<&str> {
    line.split_whitespace()
        .next()
        .filter(|t| !t.starts_with('#'))
}

fn is_our_line(line: &str) -> bool {
    let Some((control, rest)) = control_and_rest(line) else {
        return false;
    };
    rest.split_whitespace().next() == Some(MODULE)
        && (control == "sufficient" || control.starts_with("[success="))
}

fn is_capture_line(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    matches!(tokens.as_slice(), ["auth", "optional", MODULE, rest @ ..] if rest.contains(&CAPTURE_ARG))
}

fn is_any_line(line: &str) -> bool {
    is_our_line(line) || is_capture_line(line)
}

fn is_old_include(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    matches!(tokens.as_slice(), ["auth", "include", name] if OLD_INCLUDES.contains(name))
}

fn insert_line(content: &str, line: &str) -> String {
    insert_before(content, line, &["auth", "-auth", "@include"])
}

fn insert_before(content: &str, line: &str, anchors: &[&str]) -> String {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .position(|l| first_token(l).is_some_and(|t| anchors.contains(&t)))
        .unwrap_or(lines.len());
    let mut result = String::with_capacity(content.len() + line.len() + 2);
    for (index, existing) in lines.iter().enumerate() {
        if index == at {
            result.push_str(line);
            result.push('\n');
        }
        result.push_str(existing);
    }
    if at == lines.len() {
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        result.push_str(line);
        result.push('\n');
    }
    result
}

const PASSWORD_MODULES: &[&str] = &["pam_unix.so", "pam_unix2.so", "pam_sss.so"];

enum SuccessAction {
    Continue,
    End,
    Skip(usize),
}

fn control_and_rest(line: &str) -> Option<(&str, &str)> {
    let after_marker = line
        .trim_start()
        .strip_prefix("-auth")
        .or_else(|| line.trim_start().strip_prefix("auth"))?
        .trim_start();
    if let Some(bracketed) = after_marker.strip_prefix('[') {
        let end = bracketed.find(']')?;
        Some((&after_marker[..end + 2], after_marker[end + 2..].trim_start()))
    } else {
        let end = after_marker.find(char::is_whitespace).unwrap_or(after_marker.len());
        Some((&after_marker[..end], after_marker[end..].trim_start()))
    }
}

fn auth_module_name(line: &str) -> Option<&str> {
    control_and_rest(line).and_then(|(_, rest)| rest.split_whitespace().next())
}

fn success_action(control: &str) -> SuccessAction {
    if control == "sufficient" {
        return SuccessAction::End;
    }
    let Some(inner) = control.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return SuccessAction::Continue;
    };
    match inner.split_whitespace().find_map(|kv| kv.strip_prefix("success=")) {
        Some("done") => SuccessAction::End,
        Some(n) => n.parse().map(SuccessAction::Skip).unwrap_or(SuccessAction::Continue),
        None => SuccessAction::Continue,
    }
}

// Insertion point sits right before this line, so any earlier line (faillock preauth, ...) still runs first.
fn password_module_plan(content: &str) -> Option<(usize, usize)> {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let auth_indices: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| matches!(first_token(l), Some("auth" | "-auth")))
        .map(|(i, _)| i)
        .collect();
    let pos = auth_indices
        .iter()
        .position(|&i| auth_module_name(lines[i]).is_some_and(|m| PASSWORD_MODULES.contains(&m)))?;
    let line_index = auth_indices[pos];
    let (control, _) = control_and_rest(lines[line_index])?;
    let remaining_after = auth_indices.len() - pos - 1;
    let extra = match success_action(control) {
        SuccessAction::Continue => 0,
        SuccessAction::End => remaining_after,
        SuccessAction::Skip(n) => n,
    };
    Some((line_index, 1 + extra))
}

fn insert_at(content: &str, at: usize, line: &str) -> String {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let mut result = String::with_capacity(content.len() + line.len() + 2);
    for (index, existing) in lines.iter().enumerate() {
        if index == at {
            result.push_str(line);
            result.push('\n');
        }
        result.push_str(existing);
    }
    if at >= lines.len() {
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        result.push_str(line);
        result.push('\n');
    }
    result
}

// N lands a face success exactly where the password module's own success would, so it never
// skips a second factor placed after it. No recognized password module: fall back to the top.
fn insert_our_line(content: &str, module_args: &[String]) -> String {
    match password_module_plan(content) {
        Some((at, jump)) => {
            let line = with_args(format!("auth [success={jump} default=ignore] {MODULE}"), module_args);
            insert_at(content, at, &line)
        }
        None => insert_before(content, &our_line(module_args), &["auth", "-auth"]),
    }
}

fn our_line_args(line: &str) -> Vec<String> {
    control_and_rest(line)
        .map(|(_, rest)| rest.split_whitespace().skip(1).map(str::to_string).collect())
        .unwrap_or_default()
}

// Appending after the last auth line keeps every `[success=N]` jump count of the stack valid.
fn insert_after_last_auth(content: &str, line: &str) -> String {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .rposition(|l| matches!(first_token(l), Some("auth" | "-auth")))
        .map_or(lines.len(), |i| i + 1);
    let mut result = String::with_capacity(content.len() + line.len() + 2);
    for (index, existing) in lines.iter().enumerate() {
        if index == at {
            result.push_str(line);
            result.push('\n');
        }
        result.push_str(existing);
        if index + 1 == at && !existing.ends_with('\n') {
            result.push('\n');
        }
    }
    if at == lines.len() {
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        result.push_str(line);
        result.push('\n');
    }
    result
}

fn remove_lines(content: &str, matches: impl Fn(&str) -> bool) -> (String, usize) {
    let mut removed = 0;
    let kept: String = content
        .split_inclusive('\n')
        .filter(|l| {
            let drop = matches(l);
            removed += usize::from(drop);
            !drop
        })
        .collect();
    (kept, removed)
}

fn our_line(module_args: &[String]) -> String {
    with_args(format!("auth sufficient {MODULE}"), module_args)
}

fn capture_line(module_args: &[String]) -> String {
    with_args(format!("auth optional {MODULE} {CAPTURE_ARG}"), module_args)
}

fn with_args(mut line: String, module_args: &[String]) -> String {
    for arg in module_args {
        line.push(' ');
        line.push_str(arg);
    }
    line
}

fn write_atomic(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    owner: Option<(u32, u32)>,
) -> Result<(), String> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("pam");
    let temp = path.with_file_name(format!(".{name}.openhello.tmp"));
    let attempt = || -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
        if let Some((uid, gid)) = owner {
            let own = file.metadata()?;
            if own.uid() != uid || own.gid() != gid {
                std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
            }
        }
        file.sync_all()?;
        fs::rename(&temp, path)
    };
    attempt().map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("cannot write {}: {e}", path.display())
    })?;
    if let Some(dir) = path.parent().and_then(|d| File::open(d).ok()) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn ensure_backup(path: &Path, service: &str) -> Result<(), String> {
    let backup = path.with_file_name(format!("{service}{BACKUP_SUFFIX}"));
    if fs::symlink_metadata(&backup).is_ok() {
        return Ok(());
    }
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let bytes = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    write_atomic(&backup, &bytes, meta.mode(), Some((meta.uid(), meta.gid())))
}

fn read_text(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {} as text: {e}", path.display()))
}

fn refuse_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(format!(
            "{} is a symlink (probably into a tree owned by a configuration manager); it is not edited, replace it with a regular file first",
            path.display()
        )),
        _ => Ok(()),
    }
}

fn materialize(dirs: &Dirs, service: &str) -> Result<PathBuf, String> {
    let target = dirs.etc.join(service);
    refuse_symlink(&target)?;
    if target.exists() {
        return Ok(target);
    }
    let vendor = dirs.vendor.join(service);
    let meta = fs::metadata(&vendor).map_err(|_| {
        format!(
            "no PAM service file for `{service}` in {} or {}",
            dirs.etc.display(),
            dirs.vendor.display()
        )
    })?;
    let bytes = fs::read(&vendor).map_err(|e| format!("cannot read {}: {e}", vendor.display()))?;
    write_atomic(&target, &bytes, meta.mode(), Some((meta.uid(), meta.gid())))?;
    Ok(target)
}

fn rewrite(path: &Path, service: &str, content: &str) -> Result<(), String> {
    ensure_backup(path, service)?;
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    write_atomic(
        path,
        content.as_bytes(),
        meta.mode(),
        Some((meta.uid(), meta.gid())),
    )
}

fn enable_one(dirs: &Dirs, service: &str, module_args: &[String]) -> Result<String, String> {
    let path = materialize(dirs, service)?;
    let content = read_text(&path)?;
    if content.lines().any(is_our_line) {
        return Ok(format!("{service}: already enabled"));
    }
    rewrite(
        &path,
        service,
        &insert_line(&content, &our_line(module_args)),
    )?;
    Ok(format!("{service}: enabled in {}", path.display()))
}

fn disable_one(dirs: &Dirs, service: &str) -> Result<String, String> {
    let path = dirs.etc.join(service);
    refuse_symlink(&path)?;
    if !path.exists() {
        return Ok(format!(
            "{service}: not enabled (no file in {})",
            dirs.etc.display()
        ));
    }
    let content = read_text(&path)?;
    if let Some(message) = unwrap_if_wrapper(dirs, service, &content)? {
        return Ok(message);
    }
    let (kept, removed) = remove_lines(&content, is_our_line);
    if removed == 0 {
        return Ok(format!("{service}: not enabled"));
    }
    rewrite(&path, service, &kept)?;
    Ok(format!("{service}: disabled, removed {removed} line(s)"))
}

fn include_target(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["@include", name] | ["auth" | "-auth", "include" | "substack", name] => Some(name),
        _ => None,
    }
}

fn has_auth_line(text: &str) -> bool {
    text.lines()
        .any(|l| matches!(first_token(l), Some("auth" | "-auth")))
}

fn read_service(dirs: &Dirs, name: &str) -> Option<String> {
    let path = dirs.etc.join(name);
    let path = match fs::read_link(&path) {
        Ok(target) => resolve(dirs, target.to_str()?),
        Err(_) => path,
    };
    fs::read_to_string(path)
        .or_else(|_| fs::read_to_string(dirs.vendor.join(name)))
        .ok()
}

fn resolve(dirs: &Dirs, target: &str) -> PathBuf {
    match target.strip_prefix('/') {
        Some(absolute) => dirs.root.join(absolute),
        None => dirs.etc.join(target),
    }
}

fn included_stacks(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .filter_map(include_target)
        .filter(|name| !name.contains('/'))
}

fn discover_common_stack(dirs: &Dirs) -> Result<String, String> {
    let sudo = read_service(dirs, "sudo").ok_or_else(|| {
        "no PAM service file for `sudo`, so the common auth stack cannot be discovered".to_string()
    })?;
    let found = included_stacks(&sudo)
        .find(|name| read_service(dirs, name).is_some_and(|t| has_auth_line(&t)))
        .map(str::to_string);
    found.ok_or_else(|| "sudo includes no common auth stack (no `@include X` or `auth include X` pointing to a file with `auth` lines)".to_string())
}

fn discover_common_stacks(dirs: &Dirs) -> Result<Vec<String>, String> {
    let from_sudo = discover_common_stack(dirs)?;
    let mut names = list_names(&dirs.etc).unwrap_or_default();
    names.extend(list_names(&dirs.vendor).unwrap_or_default());
    names.retain(|n| !n.ends_with(BACKUP_SUFFIX) && !n.starts_with('.'));
    let texts: BTreeMap<String, String> = names
        .into_iter()
        .filter_map(|n| read_service(dirs, &n).map(|t| (n, t)))
        .collect();
    let mut includers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (name, text) in &texts {
        for stack in included_stacks(text) {
            includers.entry(stack).or_default().insert(name);
        }
    }
    let shared: Vec<&str> = includers
        .into_iter()
        .filter(|(stack, by)| by.len() > 1 && texts.get(*stack).is_some_and(|t| has_auth_line(t)))
        .map(|(stack, _)| stack)
        .collect();
    let mut stacks = vec![from_sudo];
    for &candidate in &shared {
        let wraps_another = shared
            .iter()
            .copied()
            .chain(stacks.iter().map(String::as_str))
            .any(|other| other != candidate && reaches(&texts, candidate, other));
        let chosen = stacks.iter().any(|s| s == candidate || reaches(&texts, s, candidate));
        if !wraps_another && !chosen {
            stacks.push(candidate.to_string());
        }
    }
    Ok(stacks)
}

fn reaches(texts: &BTreeMap<String, String>, from: &str, to: &str) -> bool {
    let mut pending = vec![from];
    let mut seen = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !seen.insert(name) {
            continue;
        }
        for next in texts.get(name).map(|t| included_stacks(t)).into_iter().flatten() {
            if next == to {
                return true;
            }
            pending.push(next);
        }
    }
    false
}

fn enable_common(
    dirs: &Dirs,
    module_args: &[String],
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let with_fallback = |e: String| format!("{e}\n{FALLBACK}");
    let stacks = discover_common_stacks(dirs).map_err(with_fallback)?;
    let problems: Vec<String> = stacks
        .iter()
        .filter_map(|name| enable_stack(dirs, name, module_args, say).err())
        .collect();
    if !problems.is_empty() {
        return Err(with_fallback(problems.join("\n")));
    }
    remove_other_service_lines(dirs, &stacks, say)
}

fn enable_stack(
    dirs: &Dirs,
    name: &str,
    module_args: &[String],
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    if let Some(target) = link_target(dirs, name) {
        wrap_symlink(dirs, name, &target, module_args)?;
        say(format!(
            "{name}: enabled through a wrapper that includes {target}, which your PAM tool keeps managing"
        ));
        return Ok(());
    }
    let path = materialize(dirs, name)?;
    let content = read_text(&path)?;
    let first = content.lines().any(is_our_line);
    let capture = content.lines().any(is_capture_line);
    if first && capture {
        say(format!("{name}: already enabled in {}", path.display()));
        return Ok(());
    }
    let mut updated = content;
    if !first {
        updated = insert_our_line(&updated, module_args);
    }
    if !capture {
        updated = insert_after_last_auth(&updated, &capture_line(module_args));
    }
    rewrite(&path, name, &updated)?;
    say(if first {
        format!("{name}: added the capture line in {}", path.display())
    } else {
        format!("{name}: enabled in {}", path.display())
    });
    Ok(())
}

fn upgrade_common(dirs: &Dirs, say: &mut dyn FnMut(String)) -> Result<(), String> {
    let Ok(stacks) = discover_common_stacks(dirs) else {
        say("common stack: not found, nothing to upgrade".to_string());
        return Ok(());
    };
    stacks.iter().try_for_each(|name| upgrade_stack(dirs, name, say))
}

fn upgrade_stack(dirs: &Dirs, name: &str, say: &mut dyn FnMut(String)) -> Result<(), String> {
    let path = dirs.etc.join(name);
    let content = is_regular(&path)
        .then(|| fs::read_to_string(&path).ok())
        .flatten()
        .unwrap_or_default();
    let Some(first) = content.lines().find(|l| is_our_line(l)) else {
        say(format!("{name}: not enabled, left alone"));
        return Ok(());
    };
    let args = our_line_args(first);
    let (without_main, _) = remove_lines(&content, is_our_line);
    let repositioned = insert_our_line(&without_main, &args);
    let moved = repositioned != content;
    if moved {
        say(format!(
            "{name}: moved the face line after the pre-checks, jumping over only the password module"
        ));
    }
    let mut updated = repositioned;
    if !updated.lines().any(is_capture_line) {
        updated = insert_after_last_auth(&updated, &capture_line(&args));
        say(format!("{name}: added the capture line in {}", path.display()));
    } else if !moved {
        say(format!("{name}: capture line already present"));
    }
    if updated != content {
        rewrite(&path, name, &updated)?;
    }
    Ok(())
}

fn remove_other_service_lines(
    dirs: &Dirs,
    common: &[String],
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    for service in editable_names(dirs)? {
        if !common.contains(&service) {
            remove_service_lines(dirs, &service, say)?;
        }
    }
    Ok(())
}

fn link_target(dirs: &Dirs, name: &str) -> Option<String> {
    let target = fs::read_link(dirs.etc.join(name)).ok()?;
    let target = target.to_str()?;
    is_regular(&resolve(dirs, target)).then(|| target.to_string())
}

const FORWARDED_PHASES: [&str; 3] = ["account", "password", "session"];

fn phases_in(text: &str) -> Vec<&'static str> {
    FORWARDED_PHASES
        .into_iter()
        .filter(|phase| {
            text.lines()
                .filter_map(first_token)
                .any(|t| t.trim_start_matches('-') == *phase)
        })
        .collect()
}

fn wrapper_content(module_args: &[String], target: &str, phases: &[&str]) -> String {
    let forwarded: String = phases
        .iter()
        .map(|phase| format!("{phase} include {target}\n"))
        .collect();
    format!(
        "{WRAPPER_HEADER} {target}\n{}\nauth substack {target}\n{}\n{forwarded}",
        our_line(module_args),
        capture_line(module_args)
    )
}

fn wrapped_target(content: &str) -> Option<&str> {
    let mut lines = content.lines().filter(|l| first_token(l).is_some());
    if !is_our_line(lines.next()?) {
        return None;
    }
    let target = match lines.next()?.split_whitespace().collect::<Vec<_>>()[..] {
        ["auth", "include" | "substack", target] => target,
        _ => return None,
    };
    for line in lines.filter(|l| !is_capture_line(l)) {
        match line.split_whitespace().collect::<Vec<_>>()[..] {
            [phase, "include", t] if FORWARDED_PHASES.contains(&phase) && t == target => {}
            _ => return None,
        }
    }
    Some(target)
}

fn wrap_symlink(
    dirs: &Dirs,
    name: &str,
    target: &str,
    module_args: &[String],
) -> Result<(), String> {
    let target_path = resolve(dirs, target);
    let meta = fs::metadata(&target_path)
        .map_err(|e| format!("cannot read {}: {e}", target_path.display()))?;
    let phases = phases_in(&read_text(&target_path)?);
    write_atomic(
        &dirs.etc.join(name),
        wrapper_content(module_args, target, &phases).as_bytes(),
        meta.mode(),
        Some((meta.uid(), meta.gid())),
    )
}

fn restore_symlink(dirs: &Dirs, name: &str, target: &str) -> Result<(), String> {
    let path = dirs.etc.join(name);
    let temp = path.with_file_name(format!(".{name}.openhello.tmp"));
    let _ = fs::remove_file(&temp);
    std::os::unix::fs::symlink(target, &temp)
        .and_then(|_| fs::rename(&temp, &path))
        .map_err(|e| {
            let _ = fs::remove_file(&temp);
            format!("cannot restore {} as a symlink to {target}: {e}", path.display())
        })
}

fn unwrap_if_wrapper(dirs: &Dirs, name: &str, content: &str) -> Result<Option<String>, String> {
    let Some(target) = wrapped_target(content) else {
        return Ok(None);
    };
    if !is_regular(&resolve(dirs, target)) {
        return Ok(None);
    }
    restore_symlink(dirs, name, target)?;
    Ok(Some(format!("{name}: disabled, restored the symlink to {target}")))
}

fn legacy_services_file(dirs: &Dirs) -> PathBuf {
    let root = dirs
        .etc
        .parent()
        .and_then(Path::parent)
        .unwrap_or(Path::new("/"));
    root.join(LEGACY_SERVICES_PATH.trim_start_matches('/'))
}

fn has_legacy_allowlist(line: &str) -> bool {
    is_our_line(line) && line.split_whitespace().any(|t| t.starts_with("allowlist="))
}

fn without_legacy_allowlist(line: &str) -> String {
    let (body, ending) = match line.strip_suffix('\n') {
        Some(body) => (body, "\n"),
        None => (line, ""),
    };
    let mut kept: Vec<&str> = body
        .split_whitespace()
        .filter(|t| !t.starts_with("allowlist="))
        .collect();
    if kept.is_empty() {
        kept.push(MODULE);
    }
    format!("{}{ending}", kept.join(" "))
}

fn is_regular(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn remove_service_lines(
    dirs: &Dirs,
    service: &str,
    say: &mut dyn FnMut(String),
) -> Result<(), String> {
    let path = dirs.etc.join(service);
    if !is_regular(&path) {
        return Ok(());
    }
    let Ok(content) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let (kept, removed) = remove_lines(&content, is_our_line);
    if removed > 0 {
        rewrite(&path, service, &kept)?;
        say(format!(
            "{service}: removed {removed} per-service line(s), the common stack covers it"
        ));
    }
    Ok(())
}

fn editable_names(dirs: &Dirs) -> Result<Vec<String>, String> {
    let mut names = list_names(&dirs.etc)?;
    names.retain(|n| !n.ends_with(BACKUP_SUFFIX) && !n.starts_with('.'));
    names.sort();
    Ok(names)
}

fn disable_everywhere(dirs: &Dirs, say: &mut dyn FnMut(String)) -> Result<(), String> {
    let mut touched = 0;
    for name in editable_names(dirs)? {
        let path = dirs.etc.join(&name);
        let Some(content) = is_regular(&path)
            .then(|| fs::read_to_string(&path).ok())
            .flatten()
        else {
            continue;
        };
        if let Some(message) = unwrap_if_wrapper(dirs, &name, &content)? {
            say(message);
            touched += 1;
            continue;
        }
        let (kept, removed) = remove_lines(&content, is_any_line);
        if removed > 0 {
            rewrite(&path, &name, &kept)?;
            say(format!("{name}: disabled, removed {removed} line(s)"));
            touched += 1;
        }
    }
    if touched == 0 {
        say("not enabled anywhere".to_string());
    }
    Ok(())
}

fn report_common_stack(dirs: &Dirs, say: &mut dyn FnMut(String)) {
    match discover_common_stacks(dirs) {
        Ok(stacks) => stacks.iter().for_each(|name| report_stack(dirs, name, say)),
        Err(reason) => say(format!("common stack: not found ({reason})")),
    }
}

fn report_stack(dirs: &Dirs, name: &str, say: &mut dyn FnMut(String)) {
    let path = dirs.etc.join(name);
    let text = read_service(dirs, name).unwrap_or_default();
    let capture = if text.lines().any(is_capture_line) {
        "capture line present"
    } else {
        "capture line absent"
    };
    let state = match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => match link_target(dirs, name) {
            Some(target) => format!("symlink to {target}, wrapped on enable"),
            None => "symlink (not editable)".to_string(),
        },
        Ok(_) if text.lines().any(is_our_line) => format!("line present, {capture}"),
        _ => format!("line absent, {capture}"),
    };
    say(format!("common stack: {name}, {state}"));
}

fn status(dirs: &Dirs, say: &mut dyn FnMut(String)) -> Result<(), String> {
    report_common_stack(dirs, say);
    let common = discover_common_stacks(dirs).unwrap_or_default();
    let mut names = list_names(&dirs.etc)?;
    names.sort();
    for name in names {
        let path = dirs.etc.join(&name);
        let state = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => "symlink (not editable)",
            Ok(meta) if meta.is_file() => match fs::read_to_string(&path) {
                Ok(text) if text.lines().any(is_our_line) => "enabled",
                Ok(_) => "disabled",
                Err(_) => "unreadable",
            },
            _ => continue,
        };
        let note = if state == "enabled" && !common.contains(&name) {
            " (per-service line)"
        } else {
            ""
        };
        say(format!("{name}: {state}{note}"));
    }
    Ok(())
}

fn list_names(dir: &Path) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    Ok(entries
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .collect())
}

fn is_ours(text: &str) -> bool {
    text.contains(MODULE)
}

fn migrate(dirs: &Dirs, say: &mut dyn FnMut(String)) -> Result<usize, String> {
    let mut changes = 0;
    let Ok(_) = fs::read_dir(&dirs.etc) else {
        return Ok(0);
    };
    let mut names = list_names(&dirs.etc)?;
    names.sort();
    for name in names.iter().filter(|n| {
        !OLD_STACK_FILES.contains(&n.as_str()) && !n.ends_with(BACKUP_SUFFIX) && !n.starts_with('.')
    }) {
        let path = dirs.etc.join(name);
        let regular = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        let Some(content) = regular.then(|| fs::read_to_string(&path).ok()).flatten() else {
            continue;
        };
        let (kept, removed) = remove_lines(&content, is_old_include);
        if removed > 0 {
            rewrite(&path, name, &kept)?;
            say(format!(
                "migrated: removed {removed} old `auth include` line(s) from {}",
                path.display()
            ));
            changes += removed;
        }
    }
    for name in &names {
        let path = dirs.etc.join(name);
        let regular = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        let Some(content) = regular.then(|| fs::read_to_string(&path).ok()).flatten() else {
            continue;
        };
        if name.ends_with(BACKUP_SUFFIX)
            || name.starts_with('.')
            || !content.lines().any(has_legacy_allowlist)
        {
            continue;
        }
        let migrated: String = content
            .split_inclusive('\n')
            .map(|l| {
                if has_legacy_allowlist(l) {
                    without_legacy_allowlist(l)
                } else {
                    l.to_string()
                }
            })
            .collect();
        rewrite(&path, name, &migrated)?;
        say(format!(
            "migrated: dropped the retired `allowlist=` argument from {}",
            path.display()
        ));
        changes += 1;
    }
    remove_legacy_services_file(dirs, say, &mut changes)?;
    for name in OLD_STACK_FILES {
        let path = dirs.etc.join(name);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ours = meta.is_file() && fs::read_to_string(&path).is_ok_and(|t| is_ours(&t));
        if ours {
            fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
            say(format!(
                "migrated: removed old stack file {}",
                path.display()
            ));
            changes += 1;
        } else {
            say(format!(
                "kept {}: its content is not an open-hello stack",
                path.display()
            ));
        }
    }
    Ok(changes)
}

fn remove_legacy_services_file(
    dirs: &Dirs,
    say: &mut dyn FnMut(String),
    changes: &mut usize,
) -> Result<(), String> {
    let path = legacy_services_file(dirs);
    let ours = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
        && fs::read_to_string(&path).is_ok_and(|t| t.starts_with(LEGACY_SERVICES_HEADER));
    if ours {
        fs::remove_file(&path).map_err(|e| format!("cannot remove {}: {e}", path.display()))?;
        say(format!("migrated: removed retired {}", path.display()));
        *changes += 1;
    }
    Ok(())
}

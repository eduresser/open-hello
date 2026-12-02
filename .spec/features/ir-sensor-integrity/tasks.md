# Tasks: IR sensor integrity

> feature: ir-sensor-integrity

## T-106 — Sensor: fail closed without emitter control, prove alternation [pending]
- Refs: US-038, AC-131, AC-132
- Files: crates/sensor-adapter-ir/src/lib.rs, crates/sensor-adapter-ir/src/illumination.rs, crates/sensor-adapter-ir/src/msxu.rs, crates/sensor-adapter-ir/src/emitter_xu.rs, crates/openhello-gui-core/src/strings.rs, crates/sensor-adapter-ir/tests/real_camera.rs
- Notes: remove the NoEmitter path for sign-in; the README sentence "if it does not turn on, authentication fails" becomes true. Settles ASM-039 on the real camera.
- Effort: high

## T-107 — Sensor: device, driver and format checks, stable path [pending]
- Refs: US-038, US-040, AC-133, AC-134, AC-135, AC-138
- Files: crates/sensor-adapter-ir/src/v4l2_capture.rs, crates/sensor-adapter-ir/src/ioctl.rs, crates/sensor-adapter-ir/src/lib.rs, packaging/package/openhello.env, packaging/package/postinstall.sh, scripts/install.sh, README.md
- Notes: VIDIOC_QUERYCAP driver == uvcvideo with a USB parent in sysfs; GREY/Y8/Y16 only; by-id path plus VID:PID checked at open; installer detects and writes them. Runs after T-106 (shared lib.rs).
- Effort: high

## T-108 — Engine: model hashes and FAR cap [pending]
- Refs: US-039, AC-136, AC-137
- Files: crates/engine-adapter-face/src/ffi.rs, crates/engine-adapter-face/src/engine.rs, crates/engine-adapter-face/src/far_calibration.rs, crates/openhellod/src/config.rs, crates/openhellod/src/main.rs, crates/engine-adapter-face/tests/ort_models.rs, crates/openhellod/tests/default_target_far.rs
- Notes: compare provenance.models_sha256 at load; fail closed.
- Effort: medium

## T-109 — Engine FFI: poisoned locks become errors [pending]
- Refs: US-040, AC-139
- Files: crates/engine-adapter-face/src/engine.rs, crates/engine-adapter-face/tests/frame_fixtures.rs
- Notes: runs after T-108 (shared engine.rs).
- Effort: low

## T-110 — Spike: how Windows Hello treats the IR sensor and its keys [pending]
- Refs: US-038, AC-131
- Files: .spec/features/ir-sensor-integrity/spec.md
- Notes: on the owner's dual boot, reverse-engineer/inspect the Windows Hello face pipeline (frame server, sensor group requirements, MSXU use, lit/unlit frames) and the NGC key/template protection; record findings next to this spec and settle ASM-038 and ASM-045 (tpm-secret-hardening). Needs the owner to boot Windows.
- Effort: high

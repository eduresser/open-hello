# Spec: IR sensor integrity

> feature: ir-sensor-integrity
> status: draft

## Context

The security audit of 2026-12-01 found that a camera without a controllable IR emitter is accepted whenever its stream is already bright, with no lit/unlit check; YUYV (RGB webcam) formats, virtual cameras (v4l2loopback) and an unstable `/dev/videoN` path are accepted, so a local user can feed a video of the owner's face or the RGB webcam can be used; ONNX models are loaded without checking they are the calibrated ones; the target FAR accepts any value; and malformed driver data can panic the daemon.

Owner decision (2026-12-01): fail closed when the emitter cannot be controlled; if in doubt, compare with Windows Hello by reverse engineering on the owner's dual-boot machine.

## Stories

### US-038 — Only the real IR camera can sign me in

As the owner, I want the face check to accept frames only from the real IR sensor with its emitter under OpenHello's control, so that a video, a virtual camera or the colour webcam cannot sign anyone in.

#### AC-131 — A camera whose emitter cannot be controlled is refused

- **Given** a configured camera with no face-authentication extension unit (MSXU) and no configured emitter control
- **When** a face sign-in, test or enrollment starts
- **Then** the capture fails with "IR emitter cannot be controlled", the password is asked, and the window shows that reason

#### AC-132 — Every capture proves the emitter lights the face

- **Given** a camera with a controllable emitter
- **When** a capture session starts
- **Then** OpenHello sees a lit/unlit difference that it caused (emitter on vs off) before using any frame, and refuses a stream whose brightness does not follow the emitter

#### AC-133 — Virtual and non-USB video devices are refused

- **Given** the configured node is a v4l2loopback device (or any driver other than uvcvideo with a USB parent)
- **When** OpenHello opens it
- **Then** it refuses with "not a supported IR camera" and the camera is not used

#### AC-134 — Colour formats are refused

- **Given** a device that offers only YUYV/MJPEG or other colour formats
- **When** OpenHello negotiates the format
- **Then** it accepts only greyscale IR formats (GREY, Y8, Y16) and refuses otherwise

#### AC-135 — The configured camera is the same physical device every boot

- **Given** `OPENHELLO_DEVICE` names a stable `/dev/v4l/by-id/...` path and the expected USB vendor:product
- **When** another device takes the old `/dev/videoN` number, or the path resolves to a device with a different vendor:product
- **Then** OpenHello refuses it; the installer writes the stable path and vendor:product of the detected IR camera

### US-039 — The model and threshold cannot change silently

As the owner, I want OpenHello to use only the models and threshold it was calibrated for, so that a swapped file or setting cannot raise false accepts.

#### AC-136 — Models that differ from the calibration are refused

- **Given** a YuNet or AuraFace file whose SHA-256 differs from the hash recorded in the calibration provenance
- **When** openhellod starts or loads the engine
- **Then** it refuses to match (face sign-in falls back to the password) and logs which model did not match

#### AC-137 — A loose false-accept target is refused

- **Given** `OPENHELLO_TARGET_FAR` above 1e-3
- **When** openhellod starts
- **Then** it refuses that value, logs it and keeps the default

### US-040 — Bad camera data never crashes the daemon

As the owner, I want broken or hostile driver data to be refused, so that the daemon keeps running and fails closed.

#### AC-138 — Malformed frame geometry is refused

- **Given** a driver that reports bytesperline 0, a stride smaller than the width, or a buffer index outside the mapped buffers
- **When** a frame arrives
- **Then** the frame is refused with an error, and the daemon does not panic

#### AC-139 — A poisoned engine lock becomes an internal error

- **Given** an earlier panic left an engine lock poisoned
- **When** the engine FFI is called again
- **Then** it returns an internal error status instead of aborting the daemon

## Out of scope

- Appearance-based anti-spoofing for printed photos (accepted risk, separate plan).
- Supporting cameras without any emitter control.

## Assumptions

| ID | Assumption | Status | Resolution |
|---|---|---|---|
| ASM-038 | Windows Hello only accepts certified sensors that expose emitter control and lit/unlit frames, so failing closed matches it (to be checked by reverse engineering on the owner's dual boot, T-110) | open | — |
| ASM-039 | The owner's Sunplus 2b7e:c757 and the VM pass-through cameras expose MSXU or a known XU, so fail-closed does not break them | open | — |

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-010 | Cameras without emitter control: fail closed or accept with locks? | answered | Fail closed; compare with Windows Hello by REA if in doubt (owner, 2026-12-01) |

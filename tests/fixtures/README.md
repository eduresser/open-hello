# IR frame fixtures

Infrared frames recorded from the developer's own camera, used by the tests that run without a live camera.

## Rules

- Only frames from the developer's camera. Never third-party datasets (licensing).
- Public NIR datasets are only for offline, local FAR calibration; they stay out of the repository.
- Each person is a directory `tests/fixtures/<identity>/` with `NNN.pgm` frames.
- Format: binary PGM (`P5`), 8-bit grayscale, native resolution of the IR node.
- Captures of anyone other than the developer need written consent and do not enter git without it.

## Expected format

`tests/support/frame_fixtures.rs` reads and writes this format (`read_pgm`, `write_pgm`, `load_identity`, `load_all_identities`).

## How to record

1. Find the IR emitter payload with `linux-enable-ir-emitter` (ASM-004) and export `OPENHELLO_IR_EMITTER=unit:selector:hexpayload`.
2. Use the `Sensor Adapter` (`sensor-adapter-ir`) to capture frames and save them with `write_pgm`.
3. Vary pose (yaw from -45° to 45°) and lighting.

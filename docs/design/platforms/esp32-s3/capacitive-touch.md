# Proper DIY Capacitive Touch Foil Wiring (ESP32-S3)

[English](capacitive-touch.md) · [简体中文](capacitive-touch.zh-CN.md)

The ESP32-S3 natively supports capacitive touch, and SteadKey uses **GPIO7** as the default touch button (you can reassign it to GPIO1, 2, 4–14 or disable it in the Web Manager; GPIO3 is a strapping pin and is not used for touch; GPIO14 is on the back of the board).

Simply stick a small piece of tin foil inside the plastic shell and connect a wire from **GPIO7** to the foil to get a smooth, tap-to-confirm experience close to a YubiKey 5C.

Because capacitive touch is sensitive to **electrode size, contact stability, and insulation**, follow the three guidelines below for reliable operation without false triggers.

---

## Three Essential Rules

### 1. Keep the foil small and wrap it around a padded core (Most Important)

- **Target size**: Keep the total foil area **under 1/6 of the board** — a practical guide is roughly **1/4 of the board width** by **1/3 of the board length** (about 1/12 of the area, giving comfortable margin against false taps).
- **Why oversized foil fails**: A foil pad that is too large becomes overly sensitive. Lightly brushing any part of the shell — or even touching the USB cable — can trigger an unintended single tap or long press.
- **Add thickness inside the foil**: Do not stick flat foil straight onto the shell floor. Wrap the foil smoothly around a small piece of **soft foam double-sided tape**. The thickness and spring help the foil continuously press against the wire when the shell is closed, preventing intermittent contact.
  - If you do not have foam tape, **a few folded layers of paper** or a **small wad of compressed cotton** also work.

![Recommended core material: soft foam double-sided tape](https://steadkey.zhiyi-25c.workers.dev/docs/images/capacitive-touch/01-foam-core-en.jpg)

> **Above**: The black foam layer adds thickness and spring. Cut a small piece first, then wrap it smoothly with tin foil.

### 2. Keep the wire in constant contact with the foil

- **Use a rigid wire**: The best method is to thread a short piece of **solder wire** straight through the **GPIO7** pin hole and bend it directly toward the foil pad position. Once shaped, a rigid wire stays put instead of drifting like a thin flexible jumper.
- **Leave the contact face clear**: Do not cover the foil's top contact area with tape, and keep the foil smooth rather than crumpled, so the wire always touches bare foil reliably.

### 3. Insulate the back of the board

- **Prevent shorts and interference**: Before closing the enclosure, apply a layer of **insulating tape** across the back of the board to isolate exposed solder joints from the foil and wire.
- **Alternatives**: If you do not have insulating tape, a cut piece of thin **plastic card** works well. If using **A4 paper**, pick **80 gsm or heavier** so it does not wear through over time.

---

## Wrong vs. Correct Setup

### Wrong: Oversized flat foil with no padding

![Wrong example: oversized flat wrinkled foil with tape blocking the contact surface](https://steadkey.zhiyi-25c.workers.dev/docs/images/capacitive-touch/02-wrong-oversized-en.jpg)

What goes wrong here:

- The foil covers far too much area (well above the 1/6 board limit), causing false taps when touching the shell or USB cable.
- Laid flat against the shell with no foam padding, it can lose contact with the wire once assembled.
- The foil is wrinkled and partly covered by tape, leaving an unreliable contact surface.

### Correct: Small foam-padded foil + rigid wire + back insulation

![Correct setup: small foam-padded foil, bent GPIO7 solder wire, and insulating tape on the back of the board](https://steadkey.zhiyi-25c.workers.dev/docs/images/capacitive-touch/03-correct-setup-en.jpg)

Key details shown above:

1. **Back insulation**: The back of the board is fully covered with insulating tape (or a plastic card / 80 gsm+ A4 paper).
2. **Rigid wire**: A piece of solder wire passes through **GPIO7** and bends directly to meet the foil pad location.
3. **Small padded foil**: Sized at roughly **1/4 of board width × 1/3 of board length** (total area **≤ 1/6 of the board**), wrapped neatly over soft foam double-sided tape so it stays pressed against the wire inside the closed shell.

---

## Quick Tips After Assembly

- Never connect the touch electrode to power (`VCC`) or ground (`GND`).
- Avoid touching the electrode area while powering on or enabling touch, so the chip can measure a clean idle baseline.
- After closing the shell, test both short taps and long presses over USB; if false triggers still occur, trim the foil slightly smaller.

Back to [ESP32-S3 board guide](README.md) · [SteadKey README](../../../../README.md)

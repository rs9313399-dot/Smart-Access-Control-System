# Hardware Guide

This document describes the hardware interfaces defined by `smartassecc.ino`.

## Required hardware

- NodeMCU ESP8266 development board (ESP-12E)
- IR receiver module and compatible IR remote
- One lock actuator: servo motor **or** solenoid lock
- I2C character LCD (the firmware initializes a 16×2 LCD)
- Buzzer
- For a solenoid: logic-level MOSFET driver stage and a 10 kΩ gate pull-down resistor, as noted in the firmware
- Suitable power supplies, wiring, and a common ground where required

The source code does not specify exact actuator models, current ratings, or a complete power-supply design. Select those to match the hardware being used.

## ESP8266 pin map

| Function | NodeMCU pin | GPIO | Firmware definition |
|---|---:|---:|---|
| IR receiver OUT | D5 | GPIO14 | `PIN_IR` |
| Servo signal | D6 | GPIO12 | `PIN_SERVO` |
| Solenoid MOSFET gate | D7 | GPIO13 | `PIN_SOL` |
| Buzzer control | D0 | GPIO16 | `PIN_BUZ` |
| LCD SDA | D2 | GPIO4 | `PIN_SDA` |
| LCD SCL | D1 | GPIO5 | `PIN_SCL` |
| Factory-reset input | D3 | GPIO0 | `PIN_RESET` |

The factory-reset input uses `INPUT_PULLUP`; the firmware comment identifies it as the FLASH button and says holding it for 8 seconds while running triggers a factory reset.

## Connection overview

### IR receiver
- Connect the receiver's OUT signal to **D5 (GPIO14)**.
- Connect its power and ground according to the receiver module's specifications.
- The firmware reads the receiver through the IRremote library.

### Servo lock
- Connect the servo signal wire to **D6 (GPIO12)**.
- Power the servo from a supply suitable for that servo; do not assume the NodeMCU 3.3 V pin can supply the servo's current.
- Connect the servo supply ground and NodeMCU ground together.
- Configure the locked and unlocked angles in the dashboard.

### Solenoid lock
- The firmware drives **D7 (GPIO13)** as the solenoid MOSFET gate signal.
- Use an appropriate MOSFET driver stage; the source comment specifies a **10 kΩ gate pull-down to GND**.
- Do not connect a solenoid coil directly to an ESP8266 GPIO. Use a correctly rated driver and suitable coil supply. Add appropriate inductive-load suppression as required by the driver/coil design.
- Ensure the driver ground and NodeMCU ground are common.

### Buzzer
- The firmware controls the buzzer on **D0 (GPIO16)**.
- The source comment specifies driving the buzzer through an **NPN transistor** rather than directly from the GPIO.
- Wire the transistor and buzzer according to their electrical ratings.

### I2C LCD
- Connect SDA to **D2 (GPIO4)** and SCL to **D1 (GPIO5)**.
- Firmware initializes a **16×2** LCD and probes I2C address **0x27**, then **0x3F**.
- Confirm the LCD backpack's supply-voltage requirements before connecting it to the ESP8266. In particular, ensure I2C pull-ups do not pull ESP8266 pins above their allowed logic voltage.

## Before powering on

1. Check every connection against the pin map and the labels on your exact modules.
2. Verify actuator and buzzer current requirements; use suitable external drivers and supplies.
3. Confirm all required grounds are connected together.
4. Check that no ESP8266 GPIO can be exposed to 5 V.
5. Test the servo and solenoid mechanism safely before attaching it to a door or other load.

## Firmware configuration notes

- Select **Servo motor** or **Solenoid lock** in the web dashboard to match the connected actuator.
- For a servo, set distinct locked and unlocked angles.
- LCD I2C address detection in the firmware checks **0x27** and **0x3F**.
- The firmware's pin assignments are defined near the top of the hardware section in `smartassecc.ino`. If you change wiring, update those definitions and recompile.

## Scope and safety

This guide is based on the pin definitions and initialization logic in the repository firmware. It is not a complete schematic and does not specify component part numbers, wire gauges, supply ratings, enclosure design, or electrical protection values. Validate those against the actual components. This project is a prototype and should not be treated as a certified high-security access-control product.

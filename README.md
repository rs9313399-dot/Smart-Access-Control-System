# Smart Access Control System

An ESP8266 NodeMCU-based standalone smart door access controller with a Wi-Fi access point, local web dashboard, IR remote keypad, OTP access, and servo/solenoid lock control.

> **Prototype / security notice:** This project is not validated for high-security commercial use. Test it in a controlled environment and do not rely on it as the sole security mechanism for a real property.

## Features

- **Standalone Wi-Fi access point:** The ESP8266 creates its own Wi-Fi network; an internet connection is not required.
- **Local web dashboard:** Open the dashboard at `http://192.168.4.1` after connecting to the device's Wi-Fi network.
- **First-time admin setup:** Create a master password and a separate numeric access password.
- **IR remote keypad:** Learn and map remote buttons for digits, Enter/OK, Clear/Backspace, and Cancel.
- **OTP access:** Generate time-limited numeric OTPs, configure their length and maximum successful uses, and revoke an active OTP.
- **Lock control:** Supports a servo motor or solenoid lock, with configurable servo angles and unlock timing.
- **Automatic relocking:** Configurable for the servo mechanism; the solenoid is automatically deactivated after its configured activation duration.
- **LCD and buzzer feedback:** Provides local status and input feedback.
- **Persistent configuration:** Settings are stored using ESP8266 EEPROM emulation with CRC protection.
- **Activity log:** Keeps a small in-memory event log. It is cleared when the device restarts.
- **Device management:** Change passwords and Wi-Fi settings, restart the device, or perform a factory reset.

## Hardware

The firmware is written for:

- NodeMCU ESP8266 — ESP-12E module
- IR receiver and compatible IR remote
- Servo motor **or** solenoid lock
- I2C LCD
- Buzzer

The firmware also defines a reset input. Check the pin definitions in `smartassecc.ino` and match the wiring to those definitions before powering the circuit. Do not assume a pin assignment from a different ESP8266 board.

## Software requirements

- Arduino IDE
- ESP8266 Arduino Core 3.x
- Board: **NodeMCU 1.0 (ESP-12E Module)**

Libraries referenced by the firmware:

- `ESP8266WiFi`
- `ESP8266WebServer`
- `DNSServer`
- `EEPROM`
- `Wire`
- `Servo`
- `LiquidCrystal_I2C`
- `IRremoteESP8266` (`IRremoteESP8266.h`, `IRrecv.h`, `IRutils.h`)
- BearSSL hash support (`bearssl/bearssl_hash.h`, supplied with the ESP8266 core)

The ESP8266 core supplies several of these headers. Install the required external libraries using the Arduino IDE Library Manager where available.

## Setup and upload

1. Install the Arduino IDE.
2. Install ESP8266 Arduino Core 3.x using Boards Manager.
3. Install the external libraries listed above.
4. Open `smartassecc.ino`.
5. Select **Tools → Board → ESP8266 Boards → NodeMCU 1.0 (ESP-12E Module)**.
6. Select the correct COM port.
7. Verify the pin definitions and your physical wiring.
8. Compile and upload the sketch.

## First-time use

1. Power the NodeMCU after uploading the firmware.
2. Connect a phone or computer to the Wi-Fi access point created by the ESP8266.
3. Open **http://192.168.4.1** in a browser.
4. On first use, create:
   - A master password (8–32 characters) for administrator access.
   - A separate access password (4–8 digits) for the IR remote.
5. Sign in to the dashboard with the master password.
6. Open the **IR Remote** tab. Learn each remote button by selecting **Learn** for the required function and pressing the corresponding physical remote button.
7. Configure the lock mechanism and timing in the dashboard.

The firmware rejects the access password `123456`; choose a different access password. Keep the master and access passwords different.

## OTP behavior

- OTP length is configurable from 4 to 8 digits.
- OTP validity is configurable.
- The maximum number of successful uses can be configured.
- An OTP can be revoked from the dashboard.
- The OTP value is shown when generated. The firmware keeps its salted hash in RAM rather than storing the OTP itself in persistent configuration.
- OTP state is lost when the device restarts.

## Storage and logs

- Device configuration is saved through EEPROM emulation and protected with a CRC.
- OTP state is held in RAM.
- Activity logs are held in RAM (up to the firmware's configured log capacity) and are cleared on restart.

## Safety and security notes

- Use unique, strong passwords. Never publish real Wi-Fi credentials, master passwords, access passwords, or OTPs.
- The Wi-Fi access point and local dashboard are intended for a controlled prototype environment. Assess the security model before exposing the device or connecting it to a real access-control installation.
- Test the lock's safe/locked state, power-loss behavior, and manual override before attaching it to a real door.
- A solenoid can draw substantial current and generate heat. Use an appropriately rated driver circuit and power supply; do not power a lock coil directly from an ESP8266 GPIO.
- Ensure the servo, solenoid, LCD, and ESP8266 have suitable power arrangements and a common ground where required.
- This project is not a certified commercial, life-safety, or high-security access-control system.

## Repository contents

```text
Smart-Access-Control-System/
├── smartassecc.ino
├── README.md
└── .gitignore (to be added)
```

## License

No license has been added yet. Unless a license is included in the repository, standard copyright restrictions apply to reuse and redistribution.

# Circuit Connection Diagram

This is a connection-level reference for the pin assignments used by `smartassecc.ino`. It is not a PCB schematic.

## 1. Controller and signal connections

```text
                         NodeMCU ESP8266 (ESP-12E)
                      +-----------------------------+
IR receiver OUT ------| D5 / GPIO14                 |
Servo signal ---------| D6 / GPIO12                 |
Solenoid driver IN ---| D7 / GPIO13                 |
Buzzer driver IN -----| D0 / GPIO16                 |
LCD SDA --------------| D2 / GPIO4                  |
LCD SCL --------------| D1 / GPIO5                  |
Factory reset --------| D3 / GPIO0                  |
                      |                             |
                      | GND ------------------------+---- Common GND*
                      +-----------------------------+

* Common ground is required between the NodeMCU and external driver/power
  circuits where their signals are connected.
```

## 2. IR receiver

```text
IR receiver module                 NodeMCU
------------------                 -------
OUT ------------------------------ D5 / GPIO14
GND ------------------------------ GND
VCC ------------------------------ Module-rated supply**
```

**Check the receiver module's voltage specification and ensure its OUT signal is safe for the ESP8266 GPIO.

## 3. Servo actuator (use this OR the solenoid circuit)

```text
Servo motor                        NodeMCU / supply
-----------                        ----------------
Signal --------------------------- D6 / GPIO12
Power ---------------------------- External servo supply (+)
Ground --------------------------- External supply GND
                                     |
                                     +---- NodeMCU GND
```

Use a regulated supply sized for the servo's voltage and stall current. Do not power a servo from an ESP8266 GPIO. The firmware controls the servo signal; the motor power comes from the external supply.

## 4. Solenoid actuator (alternative to servo)

Use a suitable logic-level N-channel MOSFET low-side driver. The following is a conceptual connection only; choose the MOSFET, diode, wiring, and supply ratings for the actual lock coil.

```text
                         +V_SOL (external supply)
                                  |
                             Solenoid coil
                                  |
                                  +--------- MOSFET Drain
                                  |              |
                      Flyback diode             |
                  (across coil, reverse         |
                   biased in normal use)        |
                                                 |
NodeMCU D7 / GPIO13 ---- driver input/gate ----- MOSFET Gate
                              |                  |
                         10 kΩ pull-down         |
                              |                  |
NodeMCU GND ------------------+---------------- MOSFET Source
        |
External supply GND ---------+
```

- The firmware's `PIN_SOL` output is D7 / GPIO13.
- The source code comment specifies a 10 kΩ gate pull-down to GND.
- Never connect the solenoid coil directly to an ESP8266 GPIO.
- Fit correctly rated inductive-load suppression across the coil, observing diode polarity.
- The external supply must match the solenoid's rated voltage and current.
- Connect the external supply ground and NodeMCU ground together.

## 5. Buzzer driver

The firmware comment specifies an NPN transistor driver.

```text
NodeMCU D0 / GPIO16 ---- base resistor ---- NPN transistor base
NodeMCU GND ------------------------------- NPN emitter
Buzzer low side --------------------------- NPN collector
Buzzer high side -------------------------- Buzzer-rated supply (+)
Supply GND -------------------------------- NodeMCU GND
```

Select the transistor and base resistor for the buzzer's current and voltage. Confirm whether the buzzer is active or passive and wire it according to its datasheet.

## 6. I2C LCD

```text
I2C LCD backpack                  NodeMCU
----------------                  -------
SDA ----------------------------- D2 / GPIO4
SCL ----------------------------- D1 / GPIO5
GND ----------------------------- GND
VCC ----------------------------- Compatible supply**
```

The firmware initializes a 16×2 LCD and checks I2C addresses `0x27` and `0x3F`. Check the backpack's pull-up voltage: ESP8266 GPIOs are not 5 V tolerant. Use a suitable 3.3 V-compatible arrangement or level shifting where needed.

## 7. Factory-reset button

The firmware configures D3 / GPIO0 as `INPUT_PULLUP`.

- The source comment identifies the board's FLASH button as the reset input.
- Holding the reset input LOW for 8 seconds while the firmware is running triggers factory reset.
- GPIO0 is also a boot-strap pin. Avoid holding it LOW during power-up/reset if you want normal program boot.

## 8. Important build and test checks

1. Use either the servo circuit or the solenoid driver circuit, according to the dashboard's selected lock mechanism.
2. Verify every module's voltage and current requirements from its datasheet.
3. Keep external actuator current out of the NodeMCU GPIO pins.
4. Verify common ground for connected signal/driver circuits.
5. Check polarity and wiring before applying power.
6. Test on a bench with the actuator mechanically unloaded before installing the lock.

## Scope

This diagram reflects the GPIO mapping in the firmware. The source does not define exact component part numbers, supply voltages/current ratings, resistor values for the buzzer transistor, or a complete protection design. Those must be selected for the actual hardware. This is a prototype reference, not a certified security or electrical design.

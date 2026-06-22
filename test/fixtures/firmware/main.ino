#include <WiFi.h>
#include <HTTPUpdate.h>
#include <EEPROM.h>
#include "ESPTelnet.h"

const char *ADMIN_USER = "admin";
const char *ADMIN_PASS = "admin";

ESPTelnet telnet;

void setup() {
  Serial.begin(115200);
  WiFi.begin("factory-floor", "hunter2wifi");
  Serial.print("wifi password: ");
  Serial.println("hunter2wifi");
  telnet.begin(23);
  EEPROM.begin(64);
  EEPROM.writeString(0, "device_password_123");
  httpUpdate.update(client, "http://updates.example.com/fw.bin");
}

void loop() {
  telnet.loop();
}

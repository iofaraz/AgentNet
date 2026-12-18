// AgentNet safe ESP32 endpoint. Copy secrets.example.h to secrets.h and set
// credentials locally; secrets.h is ignored by git.
#include <WiFi.h>
#include <WebServer.h>
#include <ArduinoJson.h>
#include "secrets.h"

#ifndef LED_BUILTIN
#define LED_BUILTIN 2
#endif

WebServer server(80);
bool ledOn = false;
String ledColor = "white";

bool authorized() {
  if (server.header("X-AgentNet-Device-Token") == String(AGENTNET_DEVICE_TOKEN)) return true;
  server.send(401, "application/json", "{\"ok\":false,\"error\":\"unauthorized\"}");
  return false;
}

void sendJson(const String &body) { server.send(200, "application/json", body); }


void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n=== AgentNet ESP32 Starting ===");

  pinMode(LED_BUILTIN, OUTPUT);
  digitalWrite(LED_BUILTIN, LOW);

  WiFi.mode(WIFI_STA);
  WiFi.begin(AGENTNET_WIFI_SSID, AGENTNET_WIFI_PASSWORD);

  Serial.print("Connecting to: ");
  Serial.println(AGENTNET_WIFI_SSID);

  int attempts = 0;

  while (WiFi.status() != WL_CONNECTED && attempts < 40) {
    delay(500);
    Serial.print(".");
    attempts++;
  }

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("\nWiFi connection FAILED");
    Serial.print("WiFi status: ");
    Serial.println(WiFi.status());
    return;
  }

  Serial.println("\nWiFi connected!");
  Serial.print("ESP32 IP: ");
  Serial.println(WiFi.localIP());

  const char *headerKeys[] = {"X-AgentNet-Device-Token"};
  server.collectHeaders(headerKeys, 1);

  server.on("/health", HTTP_GET, []() {
    if (!authorized()) return;
    sendJson("{\"ok\":true,\"device\":\"esp32\",\"ip\":\"" + WiFi.localIP().toString() + "\"}");
  });

  server.on("/api/devices", HTTP_GET, []() {
    if (!authorized()) return;
    String body = "{\"ok\":true,\"devices\":["
      "{\"id\":\"dht22-lab\",\"type\":\"sensor\",\"simulated\":true},"
      "{\"id\":\"led-lab\",\"type\":\"led\",\"on\":" + String(ledOn ? "true" : "false") +
      ",\"color_requested\":\"" + ledColor + "\"}]}";
    sendJson(body);
  });

  server.on("/api/sensors/dht22-lab", HTTP_GET, []() {
    if (!authorized()) return;
    float phase = (millis() % 60000) / 60000.0f;
    float temperature = 22.0f + 1.5f * phase;
    float humidity = 45.0f + 5.0f * phase;
    sendJson("{\"ok\":true,\"sensor\":\"dht22-lab\",\"simulated\":true,\"temperature_c\":" +
      String(temperature, 2) + ",\"humidity_pct\":" + String(humidity, 2) + "}");
  });

  server.on("/api/led", HTTP_POST, []() {
    if (!authorized()) return;
    JsonDocument request;
    if (deserializeJson(request, server.arg("plain"))) {
      server.send(400, "application/json", "{\"ok\":false,\"error\":\"invalid_json\"}");
      return;
    }
    String deviceId = request["device_id"] | "";
    String color = request["color"] | "white";
    if (deviceId != "led-lab" || !request["on"].is<bool>() ||
        (color != "white" && color != "red" && color != "green" && color != "blue" && color != "yellow")) {
      server.send(400, "application/json", "{\"ok\":false,\"error\":\"invalid_device_or_arguments\"}");
      return;
    }
    ledOn = request["on"].as<bool>();
    ledColor = color;
    digitalWrite(LED_BUILTIN, ledOn ? HIGH : LOW);
    sendJson("{\"ok\":true,\"device_id\":\"led-lab\",\"on\":" + String(ledOn ? "true" : "false") +
      ",\"pin_state\":" + String(digitalRead(LED_BUILTIN)) + ",\"color_requested\":\"" + ledColor + "\"}");
  });

  server.begin();
  Serial.println("AgentNet HTTP server started on port 80");
}

void loop() {
  server.handleClient();
}

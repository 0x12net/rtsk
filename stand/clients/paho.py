"""MQTT 5 subscription probe using paho-mqtt v2."""
import paho.mqtt.client as mqtt


def connected(client, userdata, flags, reason, properties):
    if reason.is_failure:
        raise RuntimeError(str(reason))
    client.subscribe("+/bench/#", qos=1)


def received(client, userdata, message):
    print(message.topic, message.retain, len(message.payload), flush=True)


client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, protocol=mqtt.MQTTv5)
client.username_pw_set("bench", "stand-password")
client.on_connect = connected
client.on_message = received
client.connect("127.0.0.1")
client.loop_forever()

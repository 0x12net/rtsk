#!/bin/sh
exec mosquitto_sub -V 5 -h 127.0.0.1 -u bench -P stand-password -t '+/bench/#' -v

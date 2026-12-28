#!/bin/bash
# Starts the engine, waits until its models are loaded, then opens the web app. If either stops, the container
# stops too, so the host restarts both.
trap 'kill $(jobs -p) 2>/dev/null; exit 0' TERM INT

cd /app/engine && python api.py &
engine=$!
until (exec 3<>/dev/tcp/127.0.0.1/5000) 2>/dev/null; do
    kill -0 "$engine" 2>/dev/null || { echo "The engine stopped while starting."; exit 1; }
    sleep 0.5
done
java $JAVA_OPTS -XX:SharedArchiveFile=/app/web/app.jsa -jar /app/web/app.jar &
wait -n
exit 1

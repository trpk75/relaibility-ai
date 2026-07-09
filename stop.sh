#!/usr/bin/env bash
echo "Stopping Reliability AI Checker..."
PID=$(lsof -ti tcp:7000)
if [ -n "$PID" ]; then
  kill -9 $PID
  echo "Killed process on port 7000 (PID: $PID)"
else
  echo "No process found on port 7000."
fi
echo "Done."

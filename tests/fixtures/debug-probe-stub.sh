#!/bin/sh
exec node "$@" -e "setInterval(() => {}, 8000)"

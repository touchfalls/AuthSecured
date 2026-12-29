#!/usr/bin/env bash
# Shared startup, console command and shutdown checks with bounded waits.
dir=$(mktemp -d)
server_pid=""
terminate_server() {
    local pid="$1"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        return 0
    fi
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 5); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    kill -9 "$pid" 2>/dev/null || true
}
cleanup() {
    if [ -n "$server_pid" ]; then
        terminate_server "$server_pid"
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$dir"
}
trap cleanup EXIT

run_smoke_server() {
    mkfifo stdin.fifo
    exec 3<> stdin.fifo
    : > startup.log
    java -Xmx1G -jar "$@" < stdin.fifo > startup.log 2>&1 &
    server_pid=$!

    started=false
    for _ in $(seq 1 180); do
        if grep -Fq 'Done (' startup.log; then
            started=true
            break
        fi
        if ! kill -0 "$server_pid" 2>/dev/null; then
            break
        fi
        sleep 1
    done

    if [ "$started" = true ]; then
        printf 'authadmin session gettimeout\n' >&3
        for _ in $(seq 1 15); do
            if grep -Fq 'Current session timeout' startup.log; then
                break
            fi
            sleep 1
        done
        printf 'stop\n' >&3
        for _ in $(seq 1 30); do
            if ! kill -0 "$server_pid" 2>/dev/null; then
                break
            fi
            sleep 1
        done
    fi
    exec 3>&-

    terminate_server "$server_pid"
    wait "$server_pid" || true
    server_pid=""

    cat startup.log
    grep -Fq 'Done (' startup.log
    grep -Fq 'Current session timeout' startup.log
}

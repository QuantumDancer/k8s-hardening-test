#!/usr/bin/env bats
# scripts/netpol-node-log.sh with a `kubectl` stub on PATH. The stub plays the cluster: `get nodes`
# names one node, `debug` names a debug pod, and `logs` runs the script the debug container would
# run, here on the test's own machine with `/host` pointed at a directory holding a canned agent
# log: a recording of the real agent (test/fixtures/netpol/network-policy-agent.log), whose flow
# lines carry the whole flow in `msg` text, not in JSON fields, plus one accepted flow. So the
# tests judge what a person reads: the summary of dropped flows, and the CPU report's fields. What
# the real agent's process is called is for the live run.
#
# Controls: CIS-EKSAM-1.1.0 4.3.2

bats_require_minimum_version 1.5.0

setup() {
  cd "$BATS_TEST_DIRNAME/.." || exit
  HOST_DIR="$BATS_TEST_TMPDIR/host"
  mkdir -p "$HOST_DIR/var/log/aws-routed-eni" "$BATS_TEST_TMPDIR/bin"
  export HOST_DIR
  # Stub, not recorded: an accepted flow, which no live run has captured; its shape follows the
  # recorded DENY lines.
  {
    cat "$BATS_TEST_DIRNAME/fixtures/netpol/network-policy-agent.log"
    echo '{"level":"info","ts":"2026-12-12T19:14:10.000Z","caller":"runtime/asm_amd64.s:1264","msg":"Flow Info: Src IP: 10.0.127.208 Src Port: 50000 Dest IP: 172.20.0.10 Dest Port: 53 Proto UDP Verdict ACCEPT Direction egress, Tier DEFAULT"}'
  } >"$HOST_DIR/var/log/aws-routed-eni/network-policy-agent.log"

  cat >"$BATS_TEST_TMPDIR/bin/kubectl" <<'EOF'
#!/usr/bin/env bash
[[ "$1 $2" == "--context k8sht" ]] || { echo "kubectl stub: not the k8sht context: $*" >&2; exit 1; }
shift 2
case "$1" in
  get) [[ "$*" == "get nodes -o name" ]] && echo node/ip-10-0-1-5.eu-central-1.compute.internal ;;
  debug)
    [[ "$*" == *"-n ${EXPECT_NAMESPACE:-kube-system} "* && "$*" == *"--profile=sysadmin"* ]] || { echo "kubectl stub: unexpected debug: $*" >&2; exit 1; }
    # The payload is the last argument, after `bash -c`.
    printf '%s' "${@: -1}" >"$BATS_TEST_TMPDIR/payload"
    # Stub, not recorded: the line `kubectl debug` prints is hand-written from kubectl's message
    # format; capture it at the next session.
    echo "Creating debugging pod node-debugger-ip-10-0-1-5-x7k2p with container debugger on node ip-10-0-1-5.eu-central-1.compute.internal."
    ;;
  -n)
    case "$3" in
      wait) ;;
      logs) bash -c "$(sed "s|/host|$HOST_DIR|g" "$BATS_TEST_TMPDIR/payload")" ;;
      delete) echo "$*" >>"$BATS_TEST_TMPDIR/deleted" ;;
      *) echo "kubectl stub: unexpected -n call: $*" >&2; exit 1 ;;
    esac
    ;;
  *) echo "kubectl stub: unexpected call: $*" >&2; exit 1 ;;
esac
EOF
  chmod +x "$BATS_TEST_TMPDIR/bin/kubectl"
  PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

@test "deny groups the dropped flows, leaves out accepted ones and the ephemeral source port, and deletes its pod" {
  run -0 scripts/netpol-node-log.sh deny
  [[ "$output" == *"== ip-10-0-1-5.eu-central-1.compute.internal"* ]]
  [[ "$output" == *'2 {"Src IP":"10.0.127.208","Dest IP":"172.20.0.1","Dest Port":443,"Proto":"TCP","Verdict":"DENY","Direction":"egress","Tier":"DEFAULT"}'* ]]
  [[ "$output" != *ACCEPT* ]]
  [[ "$output" != *47564* ]]
  grep -q 'delete pod node-debugger-ip-10-0-1-5-x7k2p' "$BATS_TEST_TMPDIR/deleted"
}

@test "K8SHT_DEBUG_NAMESPACE moves the debug pod, its wait, its logs and its deletion to that namespace" {
  export EXPECT_NAMESPACE=k8sht-evidence-netpol
  K8SHT_DEBUG_NAMESPACE=k8sht-evidence-netpol run -0 scripts/netpol-node-log.sh deny --raw
  [[ "$output" == *'Src Port: 47564'* ]]
  grep -q '^-n k8sht-evidence-netpol delete pod node-debugger-ip-10-0-1-5-x7k2p' "$BATS_TEST_TMPDIR/deleted"
}

@test "deny --raw prints each DENY line as the agent wrote it" {
  run -0 scripts/netpol-node-log.sh deny --raw
  [[ "$output" == *'"msg":"Flow Info: Src IP: 10.0.127.208 Src Port: 47564 Dest IP: 172.20.0.1 Dest Port: 443 Proto TCP Verdict DENY Direction egress, Tier DEFAULT"'* ]]
  [[ "$output" == *'Src Port: 50996'* ]]
  [[ "$output" != *ACCEPT* ]]
}

@test "deny --json prints each DENY flow as an object with numeric ports, and nothing else" {
  run -0 scripts/netpol-node-log.sh deny --json
  flows=$(tail -n +2 <<<"$output")
  [[ "$(jq -s length <<<"$flows")" == 2 ]]
  [[ "$(jq -c 'select(."Src Port" == 47564)' <<<"$flows")" == '{"Src IP":"10.0.127.208","Src Port":47564,"Dest IP":"172.20.0.1","Dest Port":443,"Proto":"TCP","Verdict":"DENY","Direction":"egress","Tier":"DEFAULT"}' ]]
}

@test "cpu reports the matched process, the window's flow count and the node's vCPUs" {
  sleep 30 &
  sleeper=$!
  K8SHT_NETPOL_AGENT_PATTERN='^sleep$' run -0 scripts/netpol-node-log.sh cpu ip-10-0-1-5.eu-central-1.compute.internal 1
  kill "$sleeper"
  [[ "$output" == *"window_seconds=1"* ]]
  [[ "$output" == *"agent_cpu_millicores="* ]]
  [[ "$output" == *"flows_logged=0"* ]]
  [[ "$output" == *"node_vcpus="* ]]
  [[ "$output" == *"process "*" sleep"* ]]
}

@test "cpu names the busiest processes when none matches the agent pattern" {
  K8SHT_NETPOL_AGENT_PATTERN='^no-such-process$' run -0 scripts/netpol-node-log.sh cpu ip-10-0-1-5.eu-central-1.compute.internal 1
  [[ "$output" == *"no process matched"* ]]
}

@test "an unknown subcommand is a usage error" {
  run -2 scripts/netpol-node-log.sh nonsense
}

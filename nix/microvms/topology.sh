# nix/microvms/topology.sh — sourced by the vm-topology guest's test script.
#
# Builds three network namespaces joined by veth pairs:
#
#   client  c0 ──── r0  router  r1 ──── s0  server
#           192.0.2.2/24     .1  198.51.100.1/24  .2
#           2001:db8:1::2/64 ::1 2001:db8:2::1/64 ::2
#
# - r1 <-> s0 has MTU 1280 in both families, so a larger DF probe from the
#   client draws Fragmentation Needed / Packet Too Big from the router.
# - The router has special routes: 203.0.113.1 / 2001:db8:3::1 unreachable,
#   .2 / ::2 prohibit, .3 / ::3 blackhole (dropped without an error).
# - The router's ICMP rate limits are 0 (and route.error_cost, globally), so
#   every probe gets its error: on a real network rate limits made error
#   counts nondeterministic.
# - The client's ping_group_range admits every gid (it is per netns, and the
#   default in a new netns is "1 0", i.e. nobody).
#
# vm_integration_test.go (TestVMTopology*) runs inside `ip netns exec client`.
set -euo pipefail

ns() { ip netns exec "$@"; }

for n in client router server; do
  ip netns add "$n"
  ns "$n" ip link set lo up
  # No DAD: addresses are usable at once, instead of tentative for ~1 s.
  ns "$n" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done

ip link add c0 netns client type veth peer name r0 netns router
ip link add r1 netns router type veth peer name s0 netns server
ns router ip link set r1 mtu 1280
ns server ip link set s0 mtu 1280

ns client ip addr add 192.0.2.2/24 dev c0
ns client ip addr add 2001:db8:1::2/64 dev c0 nodad
ns router ip addr add 192.0.2.1/24 dev r0
ns router ip addr add 2001:db8:1::1/64 dev r0 nodad
ns router ip addr add 198.51.100.1/24 dev r1
ns router ip addr add 2001:db8:2::1/64 dev r1 nodad
ns server ip addr add 198.51.100.2/24 dev s0
ns server ip addr add 2001:db8:2::2/64 dev s0 nodad

ns client ip link set c0 up
ns router ip link set r0 up
ns router ip link set r1 up
ns server ip link set s0 up

ns client ip route add default via 192.0.2.1
ns client ip -6 route add default via 2001:db8:1::1
ns server ip route add default via 198.51.100.1
ns server ip -6 route add default via 2001:db8:2::1

ns router sysctl -qw \
  net.ipv4.ip_forward=1 \
  net.ipv6.conf.all.forwarding=1 \
  net.ipv4.icmp_ratelimit=0 \
  net.ipv4.icmp_msgs_per_sec=100000 \
  net.ipv6.icmp.ratelimit=0
# Unreachable/prohibit routes answer through ip_error(), which has its own
# per-peer token bucket (net.ipv4.route.error_cost, default 1 s per error).
# That sysctl is global, not per netns, so it is set in the root namespace.
sysctl -qw net.ipv4.route.error_cost=0
ns router ip route add unreachable 203.0.113.1/32
ns router ip route add prohibit 203.0.113.2/32
ns router ip route add blackhole 203.0.113.3/32
ns router ip -6 route add unreachable 2001:db8:3::1/128
ns router ip -6 route add prohibit 2001:db8:3::2/128
ns router ip -6 route add blackhole 2001:db8:3::3/128

ns client sysctl -qw net.ipv4.ping_group_range="0 2147483647"

# Smoke the paths before handing over to Go, so a broken topology fails here
# with a readable message rather than as a wall of test failures.
ns client ip route get 198.51.100.2
ns client ip -6 route get 2001:db8:2::2
for i in $(seq 1 50); do
  if ns client ip -6 neigh show | grep -q . || [ "$i" -eq 50 ]; then break; fi
  sleep 0.1
done
echo "topology: client/router/server up"

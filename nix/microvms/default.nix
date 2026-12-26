# nix/microvms/default.nix
#
# Integration tests that need a real kernel: ping sockets, routers that send
# ICMP errors, kernels without IPv6, hosts without ping permission. Each is a
# microvm.nix guest (mkVm.nix) that runs a compiled test binary and powers
# off, gated by mkVmCheck.nix on the serial log.
#
#   vm-suite          the whole Go suite, incl. every socket and loopback test
#                     the Nix sandbox skips, then the whole suite under -race
#   vm-topology       TestVMTopology*: client -> router -> server namespaces
#                     (topology.sh) with real TTL expiry, PMTU, unreachable
#   vm-ipv4-only      TestVMFamilies on a kernel booted with ipv6.disable=1
#   vm-no-permission  TestVMFamilies with ping_group_range "1 0"
#
# Each is a check (checks.<name>, needs the kvm system feature) and an app
# (nix run .#test-<name>-vm) that keeps evidence under
# ~/.cache/icmpengine-vm/<name>/. checks.vm-all builds all four.
{
  lib,
  linkFarm,
  testBinaries,
  mkVm,
  mkVmCheck,
}:

let
  bin = "${testBinaries}/bin";

  # Any of these in the serial log fails the run. `--- SKIP` is one of them:
  # the point of the guests is that the socket tests run here, not skip. The
  # service's output reaches the console through the journal, so each line
  # carries a "[ time] icmpengine-vmtest-start[pid]: " prefix; hence `]: `
  # rather than `^` before Go's bare FAIL and panic lines.
  failPattern = "VMTEST_FAIL|--- FAIL|\\]: (FAIL|panic:)|DATA RACE|--- SKIP";

  # TestVMFamilies reads VMTEST_MODE to learn which guest it is in.
  families = mode: {
    environment.VMTEST_MODE = mode;
    script = ''
      ${bin}/icmpengine-vm.test -test.run '^TestVMFamilies$' -test.count=1 -test.v
    '';
  };

  # name -> the lines the serial log must contain, and mkVm.nix's arguments.
  guests = {
    vm-suite = {
      sentinels = [
        "VMTEST_PASS vm-suite"
        "--- PASS: TestPing"
        "--- PASS: TestHopLimitLoopback"
      ];
      # TestScaleCycles is a load test that is off without -scale-cycles. It is left
      # out by name, so that any other skip still fails the run.
      guest.script = ''
        ${bin}/icmpengine.test -test.count=1 -test.v -test.timeout=5m -test.skip '^TestScaleCycles$'
        ${bin}/icmpengine-race.test -test.count=1 -test.timeout=5m
      '';
    };

    vm-topology = {
      sentinels = [
        "topology: client/router/server up"
        "--- PASS: TestVMTopology "
        "--- PASS: TestVMTopologyConcurrent"
        "VMTEST_PASS vm-topology"
      ];
      guest = {
        environment.VMTEST_MODE = "topology";
        script = ''
          . ${./topology.sh}
          ip netns exec client ${bin}/icmpengine-vm.test \
            -test.run '^TestVMTopology' -test.count=1 -test.v -test.timeout=5m
        '';
      };
    };

    vm-ipv4-only = {
      sentinels = [
        "--- PASS: TestVMFamilies"
        "VMTEST_PASS vm-ipv4-only"
      ];
      guest = families "ipv4only" // {
        kernelParams = [ "ipv6.disable=1" ];
        enableIPv6 = false;
      };
    };

    vm-no-permission = {
      sentinels = [
        "--- PASS: TestVMFamilies"
        "VMTEST_PASS vm-no-permission"
      ];
      guest = families "noperm" // {
        pingGroupRange = "1 0";
      };
    };
  };

  vms = lib.mapAttrs (
    name: g:
    let
      runner = mkVm (g.guest // { inherit name; });
    in
    mkVmCheck {
      inherit name failPattern;
      inherit (g) sentinels;
      # The whole guest run, boot to power-off. The suite takes about a minute.
      timeout = "10m";
      launch = "exec ${runner}/bin/microvm-run";
      evidence = {
        inherit runner;
        test-binaries = testBinaries;
      };
    }
  ) guests;
in
{
  checks = lib.mapAttrs (_: v: v.check) vms // {
    vm-all = linkFarm "icmpengine-vm-all" (
      lib.mapAttrsToList (name: v: {
        inherit name;
        path = v.check;
      }) vms
    );
  };

  # test-<name>-vm: one guest run by hand, its evidence kept.
  apps = lib.mapAttrs' (name: v: lib.nameValuePair "test-${name}-vm" v.app) vms;
}

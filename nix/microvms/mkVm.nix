# nix/microvms/mkVm.nix
#
# A microvm.nix qemu guest that runs one test script and powers off. The
# host's /nix/store is shared read-only over 9p, so the compiled test
# binaries (nix/tests/test-binaries.nix) are used as built: nothing compiles
# in the guest. The guest has no network interface to the host.
#
# The oneshot icmpengine-vmtest service runs `script` as root with its output
# on the serial console, then prints exactly one of
#
#   VMTEST_PASS <name>
#   VMTEST_FAIL <name> rc=<n>
#
# and powers the guest off; mkVmCheck.nix gates on those lines.
#
# Returns microvm.nix's declaredRunner (bin/microvm-run).
{
  pkgs,
  microvm,
  nixpkgs,
}:
{
  name,
  # Shell text; a non-zero exit fails the run.
  script,
  # Extra kernel command line, e.g. [ "ipv6.disable=1" ].
  kernelParams ? [ ],
  # The root netns's net.ipv4.ping_group_range ("1 0" admits nobody).
  pingGroupRange ? "0 2147483647",
  enableIPv6 ? true,
  # Environment for the script.
  environment ? { },
}:

(nixpkgs.lib.nixosSystem {
  inherit pkgs;
  modules = [
    microvm.nixosModules.microvm
    {
      system.stateVersion = "26.05";
      networking = {
        hostName = "icmpengine-${name}";
        useDHCP = false;
        firewall.enable = false;
        inherit enableIPv6;
      };

      documentation.enable = false;
      nix.enable = false;
      security.polkit.enable = false;
      programs.command-not-found.enable = false;

      microvm = {
        hypervisor = "qemu";
        mem = 1024; # MiB; not 2048 (microvm.nix #171: qemu hangs at exactly 2 GiB)
        vcpu = 2;
        interfaces = [ ];
        shares = [
          {
            source = "/nix/store";
            mountPoint = "/nix/.ro-store";
            tag = "ro-store";
            proto = "9p";
          }
        ];
      };

      boot = {
        kernelParams = [
          "systemd.show_status=false"
          "systemd.default_standard_output=journal+console"
        ]
        ++ kernelParams;
        kernel.sysctl."net.ipv4.ping_group_range" = pingGroupRange;
      };

      systemd.services.icmpengine-vmtest = {
        description = "icmpengine VM test ${name}";
        wantedBy = [ "multi-user.target" ];
        after = [ "network.target" ];
        path = [
          pkgs.iproute2
          pkgs.procps
          pkgs.coreutils
          pkgs.gnugrep
        ];
        inherit environment;
        serviceConfig = {
          Type = "oneshot";
          StandardOutput = "journal+console";
          StandardError = "journal+console";
        };
        script = ''
          rc=0
          ${pkgs.writeShellScript "icmpengine-vmtest-${name}" script} || rc=$?
          if [ "$rc" -eq 0 ]; then
            echo "VMTEST_PASS ${name}"
          else
            echo "VMTEST_FAIL ${name} rc=$rc"
          fi
          systemctl poweroff --no-block
        '';
      };
    }
  ];
}).config.microvm.declaredRunner

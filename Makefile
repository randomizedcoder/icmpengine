# Thin wrappers. The Nix flake is the source of truth; see nix/README.md.

.PHONY: test race check vm

# All Go tests on the host. The socket tests need ping permission
# (net.ipv4.ping_group_range) and skip without it.
test:
	go test -failfast -timeout 4m ./...

race:
	go test -race -failfast -timeout 4m ./...

# Every check, including the microVM tests (x86_64 with /dev/kvm).
check:
	nix flake check -L

# Just the microVM tests.
vm:
	nix build .#checks.x86_64-linux.vm-all -L

# nix/oci.nix
#
# A scratch-based OCI image holding one icmpengine binary, tagged with its
# build variant (the default build is `latest`).
#   nix build .#oci-icmpengine && ./result | docker load
#
{
  dockerTools,
  icmpengine,
}:
dockerTools.streamLayeredImage {
  name = "icmpengine";
  tag = if icmpengine.variant == "default" then "latest" else icmpengine.variant;
  contents = [ icmpengine ];
  config = {
    Entrypoint = [ "/bin/icmpengine" ];
    ExposedPorts."8889/tcp" = { }; # prometheus /metrics (-promBind)
  };
}

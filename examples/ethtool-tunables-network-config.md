# Example: Applying ethtool tunables via /etc/config/network

You can specify ethtool flags for the supported families (offload, ring,
coalesce, channels, priv) in a device section of `/etc/config/network`.

> This does not replace flags already handled by netifd via ethtool (such as
> `rxpause`, `txpause` and `autoneg`); it only adds support for additional
> ethtool tunables.

## Example device config

```text
config device
    option name 'eth1'
    list offload 'sg on'
    list offload 'gso on'
    list offload 'gro on'
    list offload 'tso off'
    list offload 'rx_gro_list off'
    list offload 'rx_udp_gro_forwarding on'
    list ring 'rx 4096'
    list ring 'tx 4096'
    list coalesce 'rx-usecs 50'
    list coalesce 'tx-frames 128'
    list channels 'rx 4'
    list channels 'tx 4'
    list priv '<driver-priv-flag> on'
    option txqueuelen '10000'
```

## Supported ethtool tunable families

- `list offload` (ethtool -K)
- `list ring` (ethtool -G)
- `list coalesce` (ethtool -C)
- `list channels` (ethtool -L)
- `list priv` (ethtool --set-priv-flags)

Each list item is a key-value pair, e.g. `list offload 'tso off'`.

## How it works

- When netifd brings up the device, it parses these lists and applies them
  with the corresponding `system_set_ethtool*` handler (see `system-linux.c`).
- Settings are applied through ethtool generic netlink when available, with
  `SIOCETHTOOL` ioctls as fallback for older kernels. Original values are
  restored when the device is brought down or reconfigured.

## Notes

- You can specify multiple flags per family.
- Replace `<driver-priv-flag>` with a private flag supported by the driver.
- Unsupported flags are ignored and logged as a warning.
- Failed ethtool setting updates are logged as warnings with the affected
  flag or parameter name and requested value.
- Offload feature names follow the kernel `netdev_features_strings` names.
  Aliases `sg`, `gso`, `gro`, `lro`, `tso`, `rx_gro_list` and
  `rx_udp_gro_forwarding` are also accepted.
- For advanced usage, refer to the `system_set_ethtool*` handlers in
  `system-linux.c` for details on what is supported.

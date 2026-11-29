# Snowveil

Snowveil is a variant of [I2P](https://i2p.net/), based on the reference Java
I2P router 2.14.1, for places where I2P is blocked or watched. It stays fully
compatible: on the network a Snowveil router looks like any other I2P router.

## What Snowveil adds

| Feature | Setting in `router.config` | Details |
| --- | --- | --- |
| Peer connections only through a proxy you choose; never direct, no UDP, no published address | `i2np.ntcp.proxy=socks5://127.0.0.1:1080` | [CENSORSHIP-RESISTANT-TRANSPORT.md](docs/CENSORSHIP-RESISTANT-TRANSPORT.md) |
| Tor started by Snowveil, reaching the Tor network through Snowflake, WebTunnel, obfs4 or meek bridges | `i2np.ntcp.proxy=snowflake` | [SNOWFLAKE-AND-TOR.md](docs/SNOWFLAKE-AND-TOR.md) |
| Its own hardened Snowflake client: the Tor Project's Snowflake with 13 security and reliability fixes, preferred over any other client | build with `installer/pt/build-snowflake-client.sh`, copy to `pt/` | [snowflake/AUDIT.md](snowflake/AUDIT.md) |
| Several proxies used together, fastest working one first, failing ones skipped | `i2np.ntcp.proxy=snowflake, tor://127.0.0.1:9050, socks5://127.0.0.1:10808` | [SNOWFLAKE-AND-TOR.md](docs/SNOWFLAKE-AND-TOR.md#several-proxies-together) |
| Peers spread over several Tor circuits, so no single exit sees them all | `i2np.ntcp.proxy.circuits=8` (default) | [SNOWFLAKE-AND-TOR.md](docs/SNOWFLAKE-AND-TOR.md#spreading-peers-over-tor-circuits) |
| Clearnet and .onion traffic from the HTTP and SOCKS proxies out through Tor exits, one circuit per site | `i2p.tor.outproxy=true` | [SNOWFLAKE-AND-TOR.md](docs/SNOWFLAKE-AND-TOR.md#tor-exits-for-clearnet-traffic) |
| Unlisted I2P bridges: run one, or use only bridges and no reseed servers | `i2np.ntcp.bridge=true` / `i2np.ntcp.bridges=i2pbridge:...` | [CENSORSHIP-RESISTANT-TRANSPORT.md](docs/CENSORSHIP-RESISTANT-TRANSPORT.md#i2p-bridges-routers-that-are-not-on-the-public-list) |
| Tor through I2P: censored Tor users reach volunteers' private Tor bridges over I2P | I2PTunnel SOCKS tunnel with `i2ptunnel.socks.torPT=true` | [CENSORSHIP-RESISTANT-TRANSPORT.md](docs/CENSORSHIP-RESISTANT-TRANSPORT.md#tor-through-i2p-hidden-volunteer-entrances-to-tor) |

All settings need a restart. The console's Peers page shows each proxy, the
router's Tor and its bridges, and the help page has an "About Snowveil"
section.

### Using them together

In a heavily censored network, combine unlisted bridges with Snowflake:

```
i2np.ntcp.proxy=snowflake
i2np.ntcp.bridges=i2pbridge:H4sIAAAAAAAAA...
```

The censor sees only Snowflake's WebRTC traffic. Tor exits see only
connections to bridge addresses that are listed nowhere, plus any reseed
request, which also goes through Tor. The bridges supply the first routers as
well. Each part has been tested live on its own; this combination has not.

Outside the censored network, volunteer by running an I2P bridge
(`i2np.ntcp.bridge=true`), a private Tor bridge behind an I2P server tunnel
for Tor through I2P, or both.

Never point `i2np.ntcp.proxy` at a Tor that itself reaches Tor through this
router's Tor-through-I2P tunnel: each would wait for the other forever. The
tunnel warns about this at startup.

### Differences from I2P to know about

- **Same identity on the network.** Version string, network ID and protocols
  are I2P's. Keep them that way: a router that announces it is different is
  easy to pick out and block.
- **Same configuration directory as I2P** (`~/.i2p` on Linux, for example).
  Install Snowveil instead of I2P, not beside it, and never run both at once.
- **No automatic updates from the I2P project.** They would replace Snowveil
  with the standard router, so the console only tells you when one is
  available. Update by building this branch.
- **Names.** The installer uses a `snowveil` folder, and shortcuts, the
  Windows service and the systemd unit describe themselves as Snowveil. The
  package and service IDs are still `i2p`, so existing scripts keep working.
- **Report problems with Snowveil's additions here**, not to the I2P project.
- **`snowflake/` is a separate program** with its own license
  ([snowflake/LICENSE](snowflake/LICENSE)), merged with its history from the
  Tor Project's Snowflake.

## Based on I2P

The rest of this file is I2P's own README. Snowveil is built and installed the
same way.

## Installing

See [INSTALL.txt](INSTALL.txt) or the installation instructions for your system:
- [Windows](https://i2p.net/en/docs/guides/installing-i2p-on-windows/)
- [macOS](https://i2p.net/en/docs/guides/installing-i2p-on-macos/)
- [Linux](https://i2p.net/en/docs/guides/installing-i2p-on-debian-and-ubuntu/)
- [Android](https://play.google.com/store/apps/details?id=net.i2p.android)

## Documentation

[https://i2p.net/en/docs/](https://i2p.net/en/docs/)

FAQ: [https://i2p.net/en/docs/overview/faq/](https://i2p.net/en/docs/overview/faq/)

API: Run 'ant javadoc' then start at build/javadoc/index.html

## How to contribute / Hack on I2P

Please check out [HACKING.md](docs/HACKING.md) and other documents in the docs directory.

## Building packages from source

To get development branch from source control: [https://i2p.net/docs/development/new-developers/](https://i2p.net/docs/development/new-developers/)

### Prerequisites

- Java SDK (preferably Oracle or OpenJDK) 17 or higher
  - Non-linux operating systems and JVMs: See [https://trac.i2p2.de/wiki/java](https://trac.i2p2.de/wiki/java)
  - Certain subsystems for embedded (core, router, mstreaming, streaming, i2ptunnel)
    require only Java 6
- Apache Ant 1.9.8 or higher
- The xgettext, msgfmt, and msgmerge tools installed from the GNU gettext package
 [http://www.gnu.org/software/gettext/](http://www.gnu.org/software/gettext/)
- Build environment must use a UTF-8 locale.

### Ant build process

On x86 systems do:

    ant pkg

On non-x86, use one of the following instead:

    ant installer-linux
    ant installer-freebsd
    ant installer-osx

Run 'ant' with no arguments to see other build options.

### Gradle build process

Full builds of installers or updates are not yet possible, but the code can be
compiled with:

    ./gradlew assemble

This will download dependencies over the clearnet by default, including Gradle
itself. To download through a SOCKS proxy (e.g. Tor), add the following lines to
your `~/.gradle/gradle.properties`:

    systemProp.socksProxyHost=localhost
    systemProp.socksProxyPort=9150

### Development builds
Automatic CI builds are available at the [continuous integration](https://github.com/i2p/i2p.i2p/actions/workflows/ant.yml) page.

### Docker

For more information how to run I2P in Docker, see [Docker.md](Docker.md)

## Contact info

Need help? See the IRC channel #i2p on irc.freenode.net

Bug reports: [https://i2pgit.org/I2P_Developers/i2p.i2p/issues](https://i2pgit.org/I2P_Developers/i2p.i2p/issues) [http://git.idk.i2p/I2P_Developers/i2p.i2p/issues](http://git.idk.i2p/I2P_Developers/i2p.i2p/issues)

Contact information, security issues, press inquiries: [https://i2p.net/en/contact](https://i2p.net/en/contact)

Twitter: [@i2p](https://twitter.com/i2p), [@geti2p](https://twitter.com/GetI2P)

## Licenses

See [LICENSE.txt](LICENSE.txt)


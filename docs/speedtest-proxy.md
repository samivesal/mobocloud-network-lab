# Ookla through the Mobocloud SOCKS route

The official Ookla client does not honor `HTTP_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY` for SOCKS routing. This helper wraps it with a locally built, pinned `proxychains-ng` release and clears ambient proxy variables before starting Ookla.

Install the user-local helper:

```sh
sh tools/install-speedtest-proxy.sh
```

Run a quick estimate when you want an answer in a few seconds:

```sh
mobocloud-speedtest --quick
```

The quick mode uses one small HTTPS ping, a 4 MB download and a 1 MB upload through the same SOCKS route. It is much faster but less stable than Ookla. The normal command remains the full Ookla test:

```sh
mobocloud-speedtest
```
The default route is `127.0.0.1:10808`. Use another local SOCKS listener when needed:

```sh
MOBO_SOCKS_PORT=10808 sh tools/install-speedtest-proxy.sh
```

The wrapper prints Ookla JSON and exits with Ookla's result. It does not create a VPN or change system routing. The SOCKS listener must already be connected to the desired Mobocloud configuration. Verify the route separately with:

```sh
curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
```

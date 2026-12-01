# ingress-connectivity-check

This repository contains to check connectivity to a service within a Kubernetes cluster (the `server` folder) exposes by a Ingress/Gateway resource to a client (the `client` folder) outside the cluster.

The client talks to the server in all the possible ways that a client can talk to a service in a Kubernetes cluster, including:

- tcp / udp
- http / https
- grpc
- websocket

It test both very frequent and very infrequent connections, and it can be used to test the connectivity from a client to a service in a Kubernetes cluster over a long period of time. This is to verify what is received at the client when the ingress controller in between or the server is rolled out or restarted, or when the ingress controller is scaled up or down. The response always indicate which server pod and which ingress controller pod responded to the request, so it is possible to verify if the same pod is responding to all requests or if the requests are load balanced over multiple pods.

## Server

Plain nginx (the official `nginx:alpine` image, which includes the njs module). There is no custom image: the configuration is mounted from a ConfigMap.

| Port  | Protocol  | Behaviour |
|-------|-----------|-----------|
| 8080  | HTTP      | `GET /` returns the info line, `/healthz` for probes |
| 8443  | HTTPS     | same as 8080, over TLS (HTTP/1.1 and HTTP/2) |
| 50051 | gRPC h2c  | `grpc.health.v1.Health/Check` returns `SERVING`, the info line is in the `x-server-info` metadata (also served on 8080/8443) |
| 8081  | WebSocket | every message is answered with the info line (njs) |
| 9000  | TCP       | every line is answered with the info line (njs) |
| 9001  | UDP       | every datagram is answered with the info line |

The info line looks like this:

```
pod=cic-server-79c7ffd457-dbf2r pod_ip=10.244.0.6 port=8080 proto=http/HTTP/1.1 peer=10.244.0.9:51890 xff="203.0.113.7" ingress_pod="" conn=12 conn_reqs=3
```

- `pod` / `pod_ip`: the server pod that answered.
- `peer`: the address that connected to nginx. When traffic goes through an ingress controller or gateway this is the IP of that pod. Run `kubectl get pods -o wide -A | grep <ip>` to find the pod.
- `ingress_pod`: the `X-Ingress-Pod` request header, if your ingress controller sets one (see `server/examples/ingress-nginx.yaml`).
- `conn` / `conn_reqs`: the nginx connection number and the number of requests on it, which shows whether the ingress reuses its upstream connections.

### Deploy

Everything goes into the namespace `ingress-connectivity-check`. The kustomization creates it and sets it on all resources, and the examples have it set as well.

```sh
NS=ingress-connectivity-check
kubectl create namespace $NS

# Self-signed certificate for the HTTPS port (8443)
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=cic-server" \
  -addext "subjectAltName=DNS:cic-server,DNS:cic-server.$NS.svc" \
  -keyout tls.key -out tls.crt
kubectl -n $NS create secret tls cic-server-tls --cert=tls.crt --key=tls.key

kubectl apply -k server/
kubectl -n $NS rollout status deploy/cic-server
```

Then expose it with one of the examples in `server/examples/` (Ingress for ingress-nginx, or Gateway API). Adjust hostnames, classes and TLS secrets first. The TLS secret for the ingress/gateway (`cic-tls`) also has to be in the `ingress-connectivity-check` namespace:

```sh
kubectl -n $NS create secret tls cic-tls --cert=<ingress cert> --key=<ingress key>
kubectl apply -f server/examples/gateway-api.yaml   # or ingress-nginx.yaml
```

The self-signed certificate of the HTTPS backend port is not verified by the ingress/gateway: ingress-nginx doesn't verify backend certificates by default. Standard Gateway API (BackendTLSPolicy) always verifies, so the Gateway API example uses an Envoy Gateway `Backend` with `insecureSkipVerify` for `/backend-tls`. That needs the Backend API enabled in Envoy Gateway:

```sh
helm upgrade eg oci://docker.io/envoyproxy/gateway-helm -n envoy-gateway-system \
  --reuse-values --set config.envoyGateway.extensionApis.enableBackend=true
```

For other Gateway API implementations replace the `Backend` with their equivalent, or remove the `/backend-tls` rule.

To use another namespace, change `namespace:` in `server/kustomization.yaml` and in the examples.

All HTTP based protocols share one hostname on the standard ports 80 and 443, routed by path:

| URL | Backend port |
|-----|--------------|
| `http://cic.example.com/`, `https://cic.example.com/` | http (8080) |
| `https://cic.example.com/backend-tls` | https (8443), TLS re-encrypted by the ingress |
| `grpcs://cic.example.com:443` (path `/grpc.health.v1.Health/...`) | grpc (50051) |
| `ws://cic.example.com/ws`, `wss://cic.example.com/ws` | ws (8081) |

Raw TCP and UDP can't share an HTTP port. They need their own ports on the ingress controller or gateway (`tcp-services`/`udp-services` for ingress-nginx, TCPRoute/UDPRoute for Gateway API), or a separate `LoadBalancer` Service.

## Client

A single Go program that uses only the standard library (Go >= 1.24).

```sh
cd client
go build -o ingress-connectivity-check .

# HTTP, HTTPS, HTTPS backend, gRPC and WebSocket, all on cic.example.com:80/443
./ingress-connectivity-check -host cic.example.com

# plus TCP and UDP on their own ports
./ingress-connectivity-check -host cic.example.com -tcp cic.example.com:9000 -udp cic.example.com:9001
```

`-host` is a shortcut for `-http http://<host>/ -https https://<host>/ -https-backend https://<host>/backend-tls -grpc grpcs://<host>:443 -ws wss://<host>/ws`. Each of these flags can also be given on its own, and an explicit flag overrides the `-host` default (e.g. `-ws ws://cic.example.com/ws` for WebSocket over port 80).

Each target is probed in every combination of:

- **mode** `fresh`: a new connection per probe. `reuse`: one long-lived connection (HTTP keep-alive, one HTTP/2 connection for gRPC, one WebSocket, one TCP connection, one UDP socket). If it breaks, the client reconnects on the next probe.
- **speed** `fast` (`-fast`, default 1s) and `slow` (`-slow`, default 10m). The slow reuse probes show what happens to idle connections over a long time.

Every probe prints one line: the probe, OK/FAIL, latency, whether the connection was new or reused (and how long it was idle), and the server info line or the error. Changes are marked at the end of the line with `<<< POD_CHANGED(from ...)` or `<<< RECOVERED(after N failures, duration)`. On Ctrl-C a summary prints, with per-probe counts and the pods that answered.

The client never does DNS lookups while probing. Each target hostname is pinned to one IP before probing starts, so DNS failures, TTLs and round-robin answers can't affect the results. The pinned IPs are printed at startup (`# pinned host -> ip`). The IP comes from, in order:

1. `-resolve host=ip` (repeatable), e.g. `-resolve cic.example.com=203.0.113.10`
2. `-connect <ip>`: one IP for all hostnames, e.g. the load balancer IP
3. otherwise a single DNS lookup at startup (IPv4 preferred)

The Host header and TLS SNI still use the hostname from the target.

Useful flags:
- `-insecure`: skip TLS verification (self-signed ingress certificates).
- `-only-changes`: only print failures, recoveries and pod changes. Useful for long runs.
- `-modes fresh|reuse`, `-fast 0` / `-slow 0`: limit the probe set.
- `-show-headers`: response headers to print (default `X-Ingress-Pod`).
- `-timeout`: timeout per probe (default 5s).

Run `./ingress-connectivity-check -h` for all flags.

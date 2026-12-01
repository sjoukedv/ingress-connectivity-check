# ingress-connectivity-check

This repository contains to check connectivity to a service within a Kubernetes cluster (the `server` folder) exposes by a Ingress/Gateway resource to a client (the `client` folder) outside the cluster.

The client talks to the server in all the possible ways that a client can talk to a service in a Kubernetes cluster, including:

- tcp / udp
- http / https
- grpc
- websocket

It test both very frequent and very infrequent connections, and it can be used to test the connectivity from a client to a service in a Kubernetes cluster over a long period of time. This is to verify what is received at the client when the ingress controller in between or the server is rolled out or restarted, or when the ingress controller is scaled up or down. The response always indicate which server pod and which ingress controller pod responded to the request, so it is possible to verify if the same pod is responding to all requests or if the requests are load balanced over multiple pods.

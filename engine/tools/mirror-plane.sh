#!/usr/bin/env bash
# Start a real Kubernetes control plane (etcd + kube-apiserver) as Securenetes' mirror.
# No kubelet: workloads are judged by the real API server (schemas, admission, Pod Security),
# never run. Works where nested containers cannot (CI runners, VMs).
#
#   tools/mirror-plane.sh start [DIR]   -> prints the kube context name "sn-mirror"
#   tools/mirror-plane.sh stop  [DIR]
set -euo pipefail

K8S_VERSION="${K8S_VERSION:-v1.33.1}"
ETCD_VERSION="${ETCD_VERSION:-v3.5.21}"
cmd="${1:-start}"
DIR="${2:-${TMPDIR:-/tmp}/sn-mirror-plane}"
BIN="$DIR/bin"

stop() {
  for f in "$DIR"/*.pid; do [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true; done
  rm -f "$DIR"/*.pid
}

fetch() {
  mkdir -p "$BIN"
  [ -x "$BIN/kube-apiserver" ] || { curl -fsSL -o "$BIN/kube-apiserver" \
      "https://dl.k8s.io/release/$K8S_VERSION/bin/linux/amd64/kube-apiserver"; chmod +x "$BIN/kube-apiserver"; }
  [ -x "$BIN/etcd" ] || curl -fsSL "https://github.com/etcd-io/etcd/releases/download/$ETCD_VERSION/etcd-$ETCD_VERSION-linux-amd64.tar.gz" \
      | tar xz -C "$BIN" --strip-components=1 "etcd-$ETCD_VERSION-linux-amd64/etcd"
  command -v kubectl >/dev/null || { curl -fsSL -o "$BIN/kubectl" \
      "https://dl.k8s.io/release/$K8S_VERSION/bin/linux/amd64/kubectl"; chmod +x "$BIN/kubectl"; }
}

start() {
  stop
  fetch
  mkdir -p "$DIR/etcd" "$DIR/certs"
  [ -f "$DIR/sa.key" ] || openssl genrsa -out "$DIR/sa.key" 2048 2>/dev/null
  openssl rsa -in "$DIR/sa.key" -pubout -out "$DIR/sa.pub" 2>/dev/null
  token="$(openssl rand -hex 24)"
  umask 077
  echo "$token,mirror-admin,1,system:masters" > "$DIR/tokens.csv"
  "$BIN/etcd" --data-dir "$DIR/etcd" --listen-client-urls http://127.0.0.1:23790 \
    --advertise-client-urls http://127.0.0.1:23790 --listen-peer-urls http://127.0.0.1:23800 \
    > "$DIR/etcd.log" 2>&1 & echo $! > "$DIR/etcd.pid"
  sleep 2
  "$BIN/kube-apiserver" --etcd-servers=http://127.0.0.1:23790 --secure-port=16443 --bind-address=127.0.0.1 \
    --cert-dir="$DIR/certs" --token-auth-file="$DIR/tokens.csv" --authorization-mode=RBAC \
    --service-account-key-file="$DIR/sa.pub" --service-account-signing-key-file="$DIR/sa.key" \
    --service-account-issuer=https://sn-mirror.local --service-cluster-ip-range=10.96.0.0/16 \
    --enable-admission-plugins=PodSecurity > "$DIR/apiserver.log" 2>&1 & echo $! > "$DIR/apiserver.pid"
  kc="${KUBECONFIG:-$HOME/.kube/config}"
  export PATH="$BIN:$PATH"
  mkdir -p "$(dirname "$kc")"
  kubectl config --kubeconfig "$kc" set-cluster sn-mirror --server=https://127.0.0.1:16443 --insecure-skip-tls-verify=true >/dev/null
  kubectl config --kubeconfig "$kc" set-credentials sn-mirror-admin --token="$token" >/dev/null
  kubectl config --kubeconfig "$kc" set-context sn-mirror --cluster=sn-mirror --user=sn-mirror-admin >/dev/null
  for _ in $(seq 1 60); do
    kubectl --kubeconfig "$kc" --context sn-mirror get --raw /readyz >/dev/null 2>&1 && { echo sn-mirror; return 0; }
    sleep 2
  done
  echo "SOLUTION: see $DIR/apiserver.log; the mirror API server did not become ready." >&2
  return 1
}

case "$cmd" in
  start) start ;;
  stop) stop ;;
  *) echo "usage: $0 start|stop [DIR]" >&2; exit 2 ;;
esac

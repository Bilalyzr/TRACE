#!/usr/bin/env bash
# Single-node synthetic Ceph. The persistent demo uses a file in a Docker volume.
set -euo pipefail
store=memstore
if [[ ${TRACE_DISK_OSD:-0} == 1 ]]; then store=bluestore; fi
cat >/etc/ceph/ceph.conf <<EOF
[global]
fsid = $B4_CEPH_FSID
mon host = 127.0.0.1:6789
auth cluster required = none
auth service required = none
auth client required = none
osd pool default size = 1
osd pool default min size = 1
osd pool default pg num = 1
osd pool default pgp num = 1
osd pool default pg autoscale mode = off
osd crush chooseleaf type = 0
osd objectstore = $store
bluestore block size = 8589934592
bluestore block create = true
mon warn on pool no redundancy = false
mon allow pool size one = true
mon max pg per osd = 4096
[mon.a]
mon addr = 127.0.0.1:6789
[osd.0]
osd data = /var/lib/ceph/osd/ceph-0
[client.rgw.b4]
rgw frontends = beast ssl_endpoint=0.0.0.0:8443 ssl_certificate=/tls/server.pem
rgw realm = b4
rgw zonegroup = b4
rgw zone = b4
EOF
if [[ -n ${TRACE_B2_ZONE:-} ]]; then
    [[ $TRACE_B2_ZONE == b4 || $TRACE_B2_ZONE == standby ]]
    sed -i "s/^rgw zone = b4$/rgw zone = $TRACE_B2_ZONE/" /etc/ceph/ceph.conf
    # Pin the exact disposable self-signed peer certificate in the lab only.
    cp /tls/ca.pem /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
    printf '\n[osd]\nosd memory target = 939524096\n' >> /etc/ceph/ceph.conf
fi
mkdir -p /var/lib/ceph/mon/ceph-a /var/lib/ceph/osd/ceph-0 /var/run/ceph /var/lib/ceph/radosgw/ceph-rgw.b4 /var/lib/ceph/mgr/ceph-b4
if [[ ! -f /var/lib/ceph/.initialized ]]; then
ceph-authtool --create-keyring /tmp/b4.mon.keyring --gen-key -n mon. --cap mon 'allow *'
monmaptool --create --add a 127.0.0.1:6789 --fsid "$B4_CEPH_FSID" /tmp/b4.monmap
ceph-mon --mkfs -i a --monmap /tmp/b4.monmap --keyring /tmp/b4.mon.keyring --setuser root --setgroup root
fi
ceph-mon -i a --foreground --setuser root --setgroup root >/tmp/b4-mon.log 2>&1 &
for i in $(seq 1 60); do
    if timeout 3 ceph mon stat >/dev/null 2>&1; then break; fi
    sleep 1
done
timeout 10 ceph mon stat
ceph-mgr -i b4 --foreground --setuser root --setgroup root >/tmp/b4-mgr.log 2>&1 &
for i in $(seq 1 60); do
    if timeout 3 ceph mgr stat | grep -Eq '"available"[[:space:]]*:[[:space:]]*true'; then break; fi
    sleep 1
done
ceph mgr stat
if [[ ! -f /var/lib/ceph/.initialized ]]; then
ceph osd create "$B4_OSD_FSID" 0
ceph-osd -i 0 --mkfs --osd-objectstore "$store" --osd-uuid "$B4_OSD_FSID" --setuser root --setgroup root
fi
start_osd() {
    ceph-osd -i 0 --foreground --setuser root --setgroup root >>/tmp/b4-osd.log 2>&1 &
    osd_pid=$!
}
start_osd
retried=0
for i in $(seq 1 60); do
    if [[ -n ${TRACE_B2_ZONE:-} ]] && ! kill -0 "$osd_pid" 2>/dev/null; then
        # Only retry the original daemon once, with matching disk and monitor identities.
        [[ $retried == 0 && $(cat /var/lib/ceph/osd/ceph-0/fsid) == "$B4_OSD_FSID" ]]
        [[ $(cat /var/lib/ceph/osd/ceph-0/ceph_fsid) == "$B4_CEPH_FSID" ]]
        [[ $(timeout 10 ceph fsid) == "$B4_CEPH_FSID" ]]
        timeout 10 ceph osd dump | grep -F "osd.0 " | grep -F "$B4_OSD_FSID"
        retried=1
        sleep 5
        start_osd
    fi
    if timeout 3 ceph osd stat | grep -q '1 up'; then
        if [[ -z ${TRACE_B2_ZONE:-} ]]; then break; fi
        sleep 5
        if kill -0 "$osd_pid" 2>/dev/null; then break; fi
    fi
    sleep 1
done
if [[ -n ${TRACE_B2_ZONE:-} ]]; then
    kill -0 "$osd_pid"
    timeout 10 ceph osd stat | grep '1 up'
fi
ceph osd stat
ceph osd tree
ceph -s
if [[ ! -f /var/lib/ceph/.initialized ]]; then
ceph osd pool create .rgw.root 1 --yes-i-really-mean-it
ceph osd pool application enable .rgw.root rgw
ceph osd pool create b4.rgw.log 1
ceph osd pool application enable b4.rgw.log rgw
for i in $(seq 1 60); do
    if timeout 3 ceph pg stat | grep -q 'active+clean'; then break; fi
    sleep 1
done
ceph pg stat
printf 'Initializing RGW realm\n'
if [[ ${TRACE_B2_ZONE:-} == standby ]]; then
    curl -fsS --max-time 10 https://rgw:8443 >/dev/null
    echo "Fetching realm"
    radosgw-admin realm pull --url=https://rgw:8443 --rgw-realm=b4 --default --debug-rgw=5 \
        --access-key="$B2_ACCESS" --secret="$B2_SECRET" >/dev/null
    echo "Creating standby"
    radosgw-admin zone create --rgw-realm=b4 --rgw-zonegroup=b4 --rgw-zone=standby \
        --endpoints=https://standby:8443 --access-key="$B2_ACCESS" --secret="$B2_SECRET" \
        --default >/dev/null
    echo "Committing period"
    radosgw-admin period update --rgw-realm=b4 --commit >/dev/null
else
radosgw-admin realm create --rgw-realm=b4 --default
radosgw-admin zonegroup create --rgw-realm=b4 --rgw-zonegroup=b4 --master --default --endpoints=https://rgw:8443
radosgw-admin zone create --rgw-zonegroup=b4 --rgw-zone=b4 --master --default --endpoints=https://rgw:8443
radosgw-admin period update --rgw-realm=b4 --commit
if [[ ${TRACE_B2_ZONE:-} == b4 ]]; then
    radosgw-admin user create --uid=sync --display-name=sync --system \
        --access-key="$B2_ACCESS" --secret="$B2_SECRET" >/dev/null
    radosgw-admin zone modify --rgw-zone=b4 --access-key="$B2_ACCESS" --secret="$B2_SECRET" >/dev/null
    radosgw-admin period update --rgw-realm=b4 --commit >/dev/null
fi
fi
if [[ $store == bluestore ]]; then touch /var/lib/ceph/.initialized; fi
fi
exec radosgw --name client.rgw.b4 --foreground --setuser root --setgroup root --debug-rgw=5

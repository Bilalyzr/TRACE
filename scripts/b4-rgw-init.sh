#!/usr/bin/env bash
# Disposable single-node Ceph protocol lab. The OSD uses memstore; no disk devices are attached.
set -euo pipefail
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
osd objectstore = memstore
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
mkdir -p /var/lib/ceph/mon/ceph-a /var/lib/ceph/osd/ceph-0 /var/run/ceph /var/lib/ceph/radosgw/ceph-rgw.b4 /var/lib/ceph/mgr/ceph-b4
ceph-authtool --create-keyring /tmp/b4.mon.keyring --gen-key -n mon. --cap mon 'allow *'
monmaptool --create --add a 127.0.0.1:6789 --fsid "$B4_CEPH_FSID" /tmp/b4.monmap
ceph-mon --mkfs -i a --monmap /tmp/b4.monmap --keyring /tmp/b4.mon.keyring --setuser root --setgroup root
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
ceph osd create "$B4_OSD_FSID" 0
ceph-osd -i 0 --mkfs --osd-objectstore memstore --osd-uuid "$B4_OSD_FSID" --setuser root --setgroup root
ceph-osd -i 0 --foreground --setuser root --setgroup root >/tmp/b4-osd.log 2>&1 &
for i in $(seq 1 60); do
    if timeout 3 ceph osd stat | grep -q '1 up'; then break; fi
    sleep 1
done
ceph osd stat
ceph osd tree
ceph -s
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
radosgw-admin realm create --rgw-realm=b4 --default
radosgw-admin zonegroup create --rgw-realm=b4 --rgw-zonegroup=b4 --master --default --endpoints=https://rgw:8443
radosgw-admin zone create --rgw-zonegroup=b4 --rgw-zone=b4 --master --default --endpoints=https://rgw:8443
radosgw-admin period update --rgw-realm=b4 --commit
exec radosgw --name client.rgw.b4 --foreground --setuser root --setgroup root --debug-rgw=5

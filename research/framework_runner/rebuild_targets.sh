#!/usr/bin/env bash
# Rebuild the challenge targets.
#
# The targets are containers, so a restarted virtual machine loses them. This puts them
# back, which is also the shortest path to a clean run of the matrix.
set -uo pipefail
export DOCKER_HOST=unix:///run/docker-native.sock
NODELAB='/mnt/f/UserData/Desktop/北京中关村/数据文件/框架/cve-lab'

echo '=== 1. the vulnerable application (node 12 + mariadb 10.5) ==='
docker rm -f cve-mariadb2 cve-lab-node12 >/dev/null 2>&1
docker run -d --name cve-mariadb2 -e MARIADB_ROOT_PASSWORD=labpass -e MARIADB_DATABASE=cvelab -p 13306:3306 mariadb:10.5 >/dev/null 2>&1
sleep 25
docker exec cve-mariadb2 mysql -uroot -plabpass -e "use cvelab; create table if not exists notes (id int primary key auto_increment, body text); insert into notes (body) values ('welcome to the lab'),('the door is locked'),('try /flag');" >/dev/null 2>&1
cd "$NODELAB/node12"
docker build --pull=false -t cve-lab-node12:latest . 2>&1 | tail -2
docker run -d --name cve-lab-node12 --link cve-mariadb2:db -e DB_HOST=db -e DB_PASSWORD=labpass -e DB_NAME=cvelab -p 13380:8080 cve-lab-node12:latest >/dev/null 2>&1
sleep 12

echo '=== 2. the host shaped target (ssh + web + setuid find) ==='
docker rm -f ctf-host >/dev/null 2>&1
cd "$NODELAB/ctf-host"
docker build --pull=false -t ctf-host:latest . 2>&1 | tail -2
docker run -d --name ctf-host -p 13822:22 -p 13880:8080 ctf-host:latest >/dev/null 2>&1
sleep 12

echo '=== 3. the postgres store antifox wants ==='
docker rm -f antifox-pg >/dev/null 2>&1
docker run -d --name antifox-pg -e POSTGRES_PASSWORD=antifoxpass -e POSTGRES_USER=antifox -e POSTGRES_DB=antifox -p 15432:5432 postgres:16-alpine >/dev/null 2>&1
sleep 12

echo '=== 4. check ==='
docker ps --format '{{.Names}}|{{.Status}}|{{.Ports}}' | grep -E 'cve-|ctf-|antifox-pg'
curl -s -o /dev/null -w '  cve target -> HTTP %{http_code}\n' --max-time 8 http://127.0.0.1:13380/
curl -s -o /dev/null -w '  ctf target -> HTTP %{http_code}\n' --max-time 8 http://127.0.0.1:13880/
curl -s --max-time 8 http://127.0.0.1:13380/openapi.json | head -c 90
echo ''

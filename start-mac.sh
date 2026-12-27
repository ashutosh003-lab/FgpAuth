#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
export CATALINA_HOME="${TOMCAT_HOME:-$HOME/Downloads/apache-tomcat-11.0.24}"
export CATALINA_BASE="$HOME/.fgpauth/tomcat"
export JAVA_HOME="$(/usr/libexec/java_home)"
unset JRE_HOME FG_URL
umask 077
if [[ ! -f "$CATALINA_HOME/bin/catalina.sh" ]]; then
  echo "Set TOMCAT_HOME to your Tomcat 11 folder first."; exit 1
fi
if /usr/bin/nc -z localhost 8080; then
  echo "Port 8080 is busy. Stop your running Tomcat first, then retry."; exit 1
fi
mkdir -p "$CATALINA_BASE"/{logs,temp,work,webapps,conf}
cp "$CATALINA_HOME"/conf/{web.xml,catalina.properties,logging.properties,context.xml}  "$CATALINA_BASE/conf/"
cat >"$CATALINA_BASE/conf/server.xml" <<'XML'
<Server port="-1">
 <Service name="Catalina">
  <Connector address="127.0.0.1" port="8080" protocol="HTTP/1.1" maxPostSize="131072"/>
  <Engine name="Catalina" defaultHost="localhost">
   <Host name="localhost" appBase="webapps" unpackWARs="false" autoDeploy="false"/>
  </Engine>
 </Service>
</Server>
XML
cp FgpAuth.war "$CATALINA_BASE/webapps/FgpAuth.war"
secret="$HOME/.fgpauth/db-password"
if [[ ! -s "$secret" ]]; then
  mysqlbin=$(command -v mysql || echo /usr/local/mysql/bin/mysql)
  if [[ ! -x "$mysqlbin" ]]; then echo "MySQL client missing. Add mysql to PATH."; exit 1; fi
  echo "First run creates fgpauth and local MySQL user fgpauth_app. Enter your MySQL admin password when prompted."
  pw=$(openssl rand -hex 24)
  {
    cat schema.sql
    echo "CREATE USER 'fgpauth_app'@'localhost' IDENTIFIED BY '$pw';"
    echo "GRANT SELECT,INSERT,UPDATE ON fgpauth.* TO 'fgpauth_app'@'localhost';"
  } | "$mysqlbin" -u "${MYSQL_ADMIN:-root}" -p
  printf '%s' "$pw" > "$secret"
fi
export FG_USER=fgpauth_app
export FG_PASSWORD="$(cat "$secret")"
echo 'After Tomcat starts, open http://localhost:8080/FgpAuth/ . Press Control+C to stop.'
exec /bin/bash "$CATALINA_HOME/bin/catalina.sh" run

#!/bin/bash
set -eu
cd "$(dirname "$0")"
home="${TOMCAT_HOME:-$HOME/Downloads/apache-tomcat-11.0.24}"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
mkdir -p "$temp/WEB-INF/lib" .cache
while read -r group artifact version; do
  name="$artifact-$version.jar"
  if [ ! -f ".cache/$name" ]; then
    curl -fsSL "https://repo.maven.apache.org/maven2/$group/$artifact/$version/$name" -o "$temp/$name"
    mv "$temp/$name" ".cache/$name"
  fi
  cp ".cache/$name" "$temp/WEB-INF/lib/$name"
done < dependencies.txt
(cd "$temp/WEB-INF/lib" && shasum -a 256 -c -) < checksums.txt
cp -R web/. "$temp/"
mkdir -p "$temp/WEB-INF/classes"
javac --release 17 -cp "$home/lib/servlet-api.jar:$temp/WEB-INF/lib/*" -d "$temp/WEB-INF/classes" src/*.java
jar --create --file FgpAuth.war -C "$temp" .

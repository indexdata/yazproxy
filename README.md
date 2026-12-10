# YAZ Proxy - A Z39.50/SRU proxy

## Introduction

YAZ Proxy is a powerful general purpose Z39.50/SRU proxy.
The proxy application and development library is covered by the
GPL - see [LICENSE](LICENSE) for details.

## Documentation

The `doc` directory contains the documentation in DocBook format.
The HTML manual and the `yazproxy(8)` man page are built from it, and
`make yazproxy.pdf` in `doc` builds a PDF.
Read it online at https://software.indexdata.com/yazproxy/doc/

Project home page: https://www.indexdata.com/yazproxy/

## Requirements

* A C++ compiler
* [YAZ](https://www.indexdata.com/yaz/), configured
  with libxml2 support (required for SRU)
* [YAZ++](https://www.indexdata.com/yazpp/) 1.1.4
  or later
* libxml2 and libxslt (recommended, used for XSLT record conversions)
* USEMARCON (optional, for converting between MARC formats)

## Building

From a release tarball:

    ./configure
    make
    make check
    make install

When building from Git, run `./buildconf.sh` first. It fetches the
`doc/common` submodule and generates `configure`; this needs autoconf,
automake and libtool. Building the documentation also needs xsltproc
and the DocBook XSL stylesheets.

Useful `configure` options include `--prefix`, `--with-yazpp` and
`--with-usemarcon`. Run `./configure --help` for the full list.

On Debian-based systems, packages can be built with
`dpkg-buildpackage -rfakeroot`.

## Overview

YAZ Proxy builds a programmers' library `libyazproxy` and the
`yazproxy` application.

Directory structure of the YAZ Proxy package:

* `src` - YAZ Proxy library and application
* `include/yazproxy` - C++ headers for proxy
* `win` - Windows build files
* `doc` - DocBook-format documentation
* `etc` - Proxy config + XSLT files

## About the proxy

For the proxy the actual target is determined by the OtherInfo
part of the InitRequest. We've defined an OID for this which we call
PROXY. The OID is 1.2.840.10003.10.1000.81.1.

```
OtherInformation   ::= [201] IMPLICIT SEQUENCE OF SEQUENCE{
  category           [1]   IMPLICIT InfoCategory OPTIONAL,
  information        CHOICE{
    characterInfo            [2]  IMPLICIT InternationalString,
    binaryInfo               [3]  IMPLICIT OCTET STRING,
    externallyDefinedInfo    [4]  IMPLICIT EXTERNAL,
    oid                      [5]  IMPLICIT OBJECT IDENTIFIER}}
--
InfoCategory ::= SEQUENCE{
    categoryTypeId   [1]   IMPLICIT OBJECT IDENTIFIER OPTIONAL,
    categoryValue    [2]   IMPLICIT INTEGER}
```

The InfoCategory is present with categoryTypeId set to the PROXY OID
and categoryValue set to 1. The information in OtherInformation uses
characterInfo to represent the target using the form `target[:port][/db]`.

For clients that don't set the PROXY OtherInformation, a default
target can be specified using option `-t` for proxy.

## Example

We start the proxy so that it listens on port 9000. The default
target is the Index Data test server unless it is overridden by a
client in the InitRequest.

    $ yazproxy -t z3950.indexdata.com:210 @:9000

The client is started and talks to the proxy without specifying
a target. Hence this client will talk to the Index Data server,
using database `marc`.

    $ yaz-client localhost:9000/marc

The client is started and it specifies the actual target itself.

    $ yaz-client -p localhost:9000 z3950.indexdata.com/gils

With the [ZOOM](https://zoom.z3950.org/) API, set the `proxy`
option. For example, using `zoomsh` from YAZ:

    $ zoomsh
    ZOOM> set proxy localhost:9000
    ZOOM> connect z3950.indexdata.com/gils
    ZOOM> search computer

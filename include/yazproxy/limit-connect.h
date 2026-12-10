/* This file is part of YAZ Proxy.
 * Copyright (C) Index Data
 * See the file LICENSE for details.
 */

#ifndef YAZPROXY_LIMIT_CONNECT_H
#define YAZPROXY_LIMIT_CONNECT_H

#include <yaz/yconfig.h>
#include <yazproxy/bw.h>

class YAZ_EXPORT LimitConnect {
public:
    LimitConnect();
    ~LimitConnect();
    void add_connect(const char *peername);
    int get_total(const char *peername);
    void cleanup(bool all);
    void set_period(int sec);
private:
    struct Peer;

    int m_period;
    Peer *m_peers;
    Peer **lookup(const char *peername);
};

#endif

/*
 * Local variables:
 * c-basic-offset: 4
 * c-file-style: "Stroustrup"
 * indent-tabs-mode: nil
 * End:
 * vim: shiftwidth=4 tabstop=8 expandtab
 */


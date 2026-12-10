/* This file is part of YAZ Proxy.
 * Copyright (C) Index Data
 * See the file LICENSE for details.
 */

#ifndef YAZPROXY_YAZ_BW_H
#define YAZPROXY_YAZ_BW_H

#include <yaz/yconfig.h>

class YAZ_EXPORT Yaz_bw {
 public:
    Yaz_bw(int sz);
    ~Yaz_bw();
    void add_bytes(int m);
    int get_total();
 private:
    long m_sec;   // time of most recent bucket
    int *m_bucket;
    int m_ptr;
    int m_size;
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


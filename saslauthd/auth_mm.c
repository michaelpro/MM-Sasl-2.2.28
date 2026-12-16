/*
 * saslauthd authenticator "-a mm" — MainMail mail-auth S2.
 * Calls mm_sasl_checkpass (password OR app tokens).
 */
#include "auth_mm.h"

#include "mm_checkpass.h"
#include "mm_sasl_db.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

int auth_mm_init(void)
{
    if (mm_sasl_db_init() != 0) {
        syslog(LOG_ERR, "auth_mm: mm_sasl_db_init failed");
        return -1;
    }
    return 0;
}

char *auth_mm(const char *login, const char *password,
              const char *service, const char *realm)
{
    struct mm_sasl_auth_result res;
    int rc;

    (void)service;
    (void)realm;

    if (!login || !password)
        return strdup("NO");

    memset(&res, 0, sizeof(res));
    rc = mm_sasl_checkpass(login, password, &res);
    if (rc < 0)
        return strdup("NO"); /* fail closed */
    if (rc == 0)
        return strdup("OK");
    return strdup("NO");
}

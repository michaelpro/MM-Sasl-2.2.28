#include <stdio.h>
#include <stdlib.h>
#include <mysql.h>
#include <string.h>
#include <ctype.h>
#include <argon2.h> // MUST have installed libargon2 and included its header
#include <syslog.h>
#include <unistd.h> // For F_OK
#include "sasl.h"
#include "saslplug.h"
#include "mysql_plugin.h"
#include "mechanisms.h"
#include "globals.h" /* mech_option */
#include "plugin_common.h"
#include "cfile.h"

#ifndef my_bool
typedef char my_bool;
#endif

// Global static variables for prepared statement caching
static cfile cf = 0;
static MYSQL *db_conn = NULL;
static MYSQL_STMT *stmt = NULL;
static const char *query = "SELECT password FROM mailbox WHERE username=? LIMIT 1";
static sql_settings_t *config = NULL;
#define BIG_ENOUGH 4096
#define SQL_MAX_RETRIES 1000
#define SQL_RETRY_WAIT_SEC 1

/* saslauthd.conf sql_select uses %u (and optional quotes). Prepared
 * statements need ?. Leave an already-parameterized query alone. */
static char *sql_select_for_prepare(const char *in)
{
    const char *s;
    char *out, *d;
    size_t n;

    if (!in || !in[0])
        return NULL;

    n = strlen(in) + 1;
    out = malloc(n);
    if (!out)
        return NULL;
    d = out;
    for (s = in; *s; ) {
        if ((s[0] == '\'' || s[0] == '"') && s[1] == '%' && s[2] == 'u'
            && s[3] == s[0]) {
            *d++ = '?';
            s += 4;
        } else if (s[0] == '%' && s[1] == 'u') {
            *d++ = '?';
            s += 2;
        } else {
            *d++ = *s++;
        }
    }
    *d = '\0';
    return out;
}

static char *sql_dup_trimmed(const char *s)
{
    size_t n;
    char *d;

    if (!s)
        s = "";
    while (*s && isspace((unsigned char) *s))
        s++;
    n = strlen(s);
    while (n > 0 && isspace((unsigned char) s[n - 1]))
        n--;
    d = malloc(n + 1);
    if (!d)
        return NULL;
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

static char *sql_cf_get(cfile cf, const char *k1, const char *k2,
                        const char *k3, const char *def)
{
    const char *v = NULL;

    if (k1)
        v = cfile_getstring(cf, k1, NULL);
    if ((!v || !v[0]) && k2)
        v = cfile_getstring(cf, k2, NULL);
    if ((!v || !v[0]) && k3)
        v = cfile_getstring(cf, k3, NULL);
    if (!v || !v[0])
        v = def ? def : "";
    return sql_dup_trimmed(v);
}

static void sql_close_conn(void)
{
    if (stmt) {
        mysql_stmt_close(stmt);
        stmt = NULL;
    }
    if (db_conn) {
        mysql_close(db_conn);
        db_conn = NULL;
    }
}

int initialize_mysql_config(void)
{
    int ret = 0;
    if (config == NULL)
    {
        config = calloc(1, sizeof(struct sql_settings));
        if (config == NULL)
        {
            syslog(LOG_ERR, "Could not allocate memory for config settings sql_settings");
            return -1;
        }
    }

    char complaint[BIG_ENOUGH];

    char *configname = NULL;
    /* name of config file may be given with -O option */
    if (mech_option)
    {
        configname = mech_option;
    }
    else if (access("/usr/local/etc/saslauthd.conf", F_OK) == 0)
    {
        configname = "/usr/local/etc/saslauthd.conf";
    }
    else
    {
        configname = NULL;
    }

    if (configname)
    {
        if (!(cf = cfile_read(configname, complaint, sizeof(complaint))))
        {
            syslog(LOG_ERR, "mysql_plugin_new error line 58 reading config file %s", complaint);
            return -1;
        }
    }
    if (cf)
    {
        free(config->sql_hostnames);
        free(config->sql_user);
        free(config->sql_passwd);
        free(config->sql_database);
        free(config->sql_select);

        /* -O file keys: sql_host / sql_hostname / sql_hostnames,
         * sql_user / sql_username, sql_passwd / sql_password / sql_pass */
        config->sql_hostnames = sql_cf_get(cf, "sql_hostnames", "sql_hostname",
                                           "sql_host", "localhost");
        config->sql_user = sql_cf_get(cf, "sql_user", "sql_username",
                                      NULL, "root");
        config->sql_passwd = sql_cf_get(cf, "sql_passwd", "sql_password",
                                        "sql_pass", "");
        config->sql_database = sql_cf_get(cf, "sql_database", "sql_db",
                                          NULL, "postfixadmin");
        config->sql_select = sql_cf_get(cf, "sql_select", "sql_statement",
                                        NULL, query);
        config->sql_port = cfile_getint(cf, "sql_port", 3306);
        config->sql_usessl = cfile_getswitch(cf, "sql_ssl", 0);
        if (!config->sql_usessl)
            config->sql_usessl = cfile_getswitch(cf, "sql_usessl", 0);

        syslog(LOG_NOTICE,
               "sql config file=%s host=%s user=%s db=%s port=%d password=%s",
               configname,
               config->sql_hostnames ? config->sql_hostnames : "(null)",
               config->sql_user ? config->sql_user : "(null)",
               config->sql_database ? config->sql_database : "(null)",
               config->sql_port,
               (config->sql_passwd && config->sql_passwd[0]) ? "set" : "empty");
    }
    else
    {
        syslog(LOG_ERR, "Could not read config file");
        return -1;
    }
    cfile_free(cf);
    cf = 0;
    return ret;
}

/* Open (or re-open) the MariaDB connection and prepare the SELECT.
 * Closes any existing handle first so this is safe after a timeout. */
int mariadb_init(sql_settings_t *settings)
{
    const char *raw_q;
    char *q = NULL;
    unsigned int port = 0;
    unsigned int connect_timeout = 5;

    sql_close_conn();

    if (config == NULL || config->sql_hostnames == NULL) {
        if (initialize_mysql_config() != 0)
            return -1;
    }
    if (settings == NULL)
        settings = config;
    if (settings == NULL || settings->sql_hostnames == NULL) {
        syslog(LOG_ERR, "mariadb_init: no SQL settings");
        return -1;
    }

    db_conn = mysql_init(NULL);
    if (!db_conn) {
        syslog(LOG_ERR, "mysql_init() failed");
        return -1;
    }

    mysql_options(db_conn, MYSQL_OPT_CONNECT_TIMEOUT, &connect_timeout);

    if (settings->sql_port > 0)
        port = (unsigned int) settings->sql_port;

    if (!mysql_real_connect(db_conn, settings->sql_hostnames, settings->sql_user,
                            settings->sql_passwd, settings->sql_database, port,
                            NULL, settings->sql_usessl ? CLIENT_SSL : 0)) {
        syslog(LOG_ERR, "Error connecting to MySQL: %s (%u)",
               mysql_error(db_conn), mysql_errno(db_conn));
        mysql_close(db_conn);
        db_conn = NULL;
        return -1;
    }

    raw_q = (settings->sql_select && settings->sql_select[0])
            ? settings->sql_select
            : query;
    q = sql_select_for_prepare(raw_q);
    if (!q) {
        syslog(LOG_ERR, "mariadb_init: cannot rewrite sql_select");
        mysql_close(db_conn);
        db_conn = NULL;
        return -1;
    }

    stmt = mysql_stmt_init(db_conn);
    if (!stmt) {
        syslog(LOG_ERR, "mysql_stmt_init(), out of memory");
        free(q);
        mysql_close(db_conn);
        db_conn = NULL;
        return -1;
    }

    if (mysql_stmt_prepare(stmt, q, strlen(q))) {
        syslog(LOG_ERR, "mysql_stmt_prepare() failed: %s (%u) query=[%s]",
               mysql_stmt_error(stmt), mysql_stmt_errno(stmt), q);
        free(q);
        mysql_stmt_close(stmt);
        stmt = NULL;
        mysql_close(db_conn);
        db_conn = NULL;
        return -1;
    }
    free(q);

    return 0;
}

/* Close the dead handle and re-init. On init failure, wait and retry
 * until *retries reaches SQL_MAX_RETRIES. Returns 0 with a live stmt. */
static int sql_reinit_with_retry(int *retries)
{
    sql_close_conn();

    while (*retries < SQL_MAX_RETRIES) {
        (*retries)++;
        if (mariadb_init(config) == 0)
            return 0;
        syslog(LOG_ERR,
               "mariadb re-init failed (attempt %d/%d), waiting %d second(s)",
               *retries, SQL_MAX_RETRIES, SQL_RETRY_WAIT_SEC);
        sleep(SQL_RETRY_WAIT_SEC);
    }
    return -1;
}

static void sql_log_stmt_err(const char *what)
{
    unsigned int err = stmt ? mysql_stmt_errno(stmt)
                            : (db_conn ? mysql_errno(db_conn) : 0);
    const char *msg = stmt ? mysql_stmt_error(stmt)
                           : (db_conn ? mysql_error(db_conn) : "no connection");
    syslog(LOG_ERR, "%s failed: %s (%u)", what, msg, err);
}

/* Authentication. Connection/query errors re-init the handle (up to
 * SQL_MAX_RETRIES waits). MYSQL_NO_DATA is "no such user", not a DB error. */
char *sql_auth(const char *login, const char *password, const char *service, const char *realm)
{
    char *ret = NULL;
    MYSQL_BIND bind_param, bind_result;
    char hash_from_db[512];
    unsigned long hash_len;
    my_bool hash_is_null;
    int retries = 0;
    int fetch_rc;
    char *hash_type;
    char *hash_data;
    char *full_hash;
    (void) service;
    (void) realm;

    if (login == NULL || password == NULL)
        return strdup("NO");

    if (config == NULL || config->sql_hostnames == NULL) {
        if (initialize_mysql_config() != 0)
            return strdup("NO database initialization failed");
    }

retry_query:
    if (db_conn == NULL || stmt == NULL) {
        if (mariadb_init(config) != 0) {
            if (sql_reinit_with_retry(&retries) != 0)
                return strdup("NO database initialization failed");
        }
    }

    memset(&bind_param, 0, sizeof(bind_param));
    memset(&bind_result, 0, sizeof(bind_result));
    memset(hash_from_db, 0, sizeof(hash_from_db));
    hash_len = 0;
    hash_is_null = 0;

    bind_param.buffer_type = MYSQL_TYPE_STRING;
    bind_param.buffer = (void *) login;
    bind_param.buffer_length = strlen(login);

    if (mysql_stmt_bind_param(stmt, &bind_param)) {
        sql_log_stmt_err("mysql_stmt_bind_param");
        goto db_error;
    }

    bind_result.buffer_type = MYSQL_TYPE_STRING;
    bind_result.buffer = hash_from_db;
    bind_result.buffer_length = sizeof(hash_from_db) - 1;
    bind_result.length = &hash_len;
    bind_result.is_null = &hash_is_null;

    if (mysql_stmt_bind_result(stmt, &bind_result)) {
        sql_log_stmt_err("mysql_stmt_bind_result");
        goto db_error;
    }

    if (mysql_stmt_execute(stmt)) {
        sql_log_stmt_err("mysql_stmt_execute");
        goto db_error;
    }

    if (mysql_stmt_store_result(stmt)) {
        sql_log_stmt_err("mysql_stmt_store_result");
        goto db_error;
    }

    fetch_rc = mysql_stmt_fetch(stmt);
    if (fetch_rc == MYSQL_NO_DATA || hash_is_null) {
        mysql_stmt_free_result(stmt);
        return strdup("NO");
    }
    if (fetch_rc != 0) {
        sql_log_stmt_err("mysql_stmt_fetch");
        mysql_stmt_free_result(stmt);
        goto db_error;
    }

    hash_from_db[sizeof(hash_from_db) - 1] = '\0';
    hash_type = strtok(hash_from_db, "$");
    hash_data = strtok(NULL, "}");

    if (hash_type == NULL || hash_data == NULL) {
        syslog(LOG_ERR, "Invalid hash format in database");
        mysql_stmt_free_result(stmt);
        return strdup("NO invalid hash format in database");
    }

    full_hash = malloc(strlen(hash_data) + 3);
    if (full_hash == NULL) {
        syslog(LOG_ERR, "Memory allocation failed");
        mysql_stmt_free_result(stmt);
        return strdup("NO memory allocation failed");
    }
    strcpy(full_hash, "$");
    strcat(full_hash, hash_data);

    if (hash_type[0] == '{')
        hash_type++;

    if (strncmp(hash_type, "ARGON2ID", 8) == 0) {
        if (argon2_verify(full_hash, password, strlen(password), Argon2_id) == ARGON2_OK)
            ret = strdup("OK");
        else {
            ret = strdup("NO");
            syslog(LOG_DEBUG, "Password verification failed");
        }
    } else if (strncmp(hash_type, "ARGON2I", 7) == 0) {
        int Result = argon2_verify(full_hash, password, strlen(password), Argon2_i);
        if (Result == ARGON2_OK)
            ret = strdup("OK");
        else {
            ret = strdup("NO");
            syslog(LOG_DEBUG, "Password verification failed %d", Result);
        }
    } else {
        syslog(LOG_ERR, "Unsupported hash type: %s", hash_type);
        ret = strdup("NO unsupported hash type");
    }

    free(full_hash);
    mysql_stmt_free_result(stmt);
    return ret;

db_error:
    if (sql_reinit_with_retry(&retries) != 0)
        return strdup("NO database initialization failed");
    goto retry_query;
}

void mariadb_deinit(void)
{
    sql_close_conn();
    if (config)
    {
        free(config->sql_hostnames);
        free(config->sql_user);
        free(config->sql_passwd);
        free(config->sql_database);
        free(config->sql_select);
        free(config);
        config = NULL;
    }
}


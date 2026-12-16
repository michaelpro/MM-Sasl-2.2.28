#ifndef AUTH_MM_H
#define AUTH_MM_H

int auth_mm_init(void);
char *auth_mm(const char *login, const char *password,
              const char *service, const char *realm);

#endif /* AUTH_MM_H */

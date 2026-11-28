#include <security/pam_appl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct credentials { const char *password; const char *factor; };

static int conversation(int count, const struct pam_message **messages,
                        struct pam_response **responses, void *data) {
    const struct credentials *creds = data;
    struct pam_response *out = calloc((size_t)count, sizeof(*out));
    if (!out) return PAM_BUF_ERR;
    for (int i = 0; i < count; ++i) {
        if (messages[i]->msg_style != PAM_PROMPT_ECHO_OFF &&
            messages[i]->msg_style != PAM_PROMPT_ECHO_ON) continue;
        out[i].resp = strdup(strstr(messages[i]->msg, "TOTP") ? creds->factor : creds->password);
        if (!out[i].resp) {
            for (int j = 0; j < i; ++j) free(out[j].resp);
            free(out);
            return PAM_BUF_ERR;
        }
    }
    *responses = out;
    return PAM_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc != 6) return 2;
    const char *service = argv[1], *tty = argv[2], *rhost = argv[3];
    struct credentials creds = { argv[4], "" };
    char factor[128];
    if (!fgets(factor, sizeof(factor), stdin)) return 2;
    factor[strcspn(factor, "\r\n")] = 0;
    creds.factor = factor;
    int expect_success = strcmp(argv[5], "success") == 0;
    struct pam_conv conv = { conversation, &creds };
    pam_handle_t *pamh = NULL;
    int rc = pam_start(service, "root", &conv, &pamh);
    if (rc == PAM_SUCCESS) rc = pam_set_item(pamh, PAM_TTY, tty);
    if (rc == PAM_SUCCESS && *rhost) rc = pam_set_item(pamh, PAM_RHOST, rhost);
    if (rc == PAM_SUCCESS) rc = pam_authenticate(pamh, 0);
    if (pamh) pam_end(pamh, rc);
    int success = rc == PAM_SUCCESS;
    printf("root recovery service=%s tty=%s remote=%s expected=%s actual=%s\n",
           service, tty, *rhost ? "yes" : "no",
           expect_success ? "success" : "failure", success ? "success" : "failure");
    return success == expect_success ? 0 : 1;
}

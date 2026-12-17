/*
 * Two devices of alice verify each other by emoji through the C API
 * alone. The first makes alice's cross-signing keys; the second asks
 * every device of alice to verify; the first accepts, the second starts,
 * and after the keys are exchanged each prints the seven emoji it shows,
 * which must be the same. Each confirms, and then each trusts the other
 * as verified, and the second, having asked the first for alice's
 * private keys and the key backup's key, trusts alice's identity, holds
 * every key, and adds to the backup. tests/c/run.sh builds it against
 * the installed header and library and runs it against the fake
 * homeserver.
 *
 *     verify URL
 */
#include <matrix-sdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *alice = "@alice:fake.local";

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

/* A new device of alice, logged in, after its first sync. */
static matrix_client *start(const char *url) {
    matrix_client_options options = {0};
    options.homeserver = url;
    options.pickle_key = (const uint8_t *)"alice";
    options.pickle_key_len = 5;
    matrix_client *client = NULL;
    if (matrix_client_new(&options, &client) != MATRIX_OK) {
        fprintf(stderr, "matrix_client_new failed\n");
        exit(1);
    }
    check(client, matrix_client_login(client, "alice", "wonderland"), "login");
    check(client, matrix_client_sync(client, 0), "sync");
    return client;
}

static void sync(matrix_client *client) {
    check(client, matrix_client_sync(client, 0), "sync");
}

static matrix_verification_info info_of(matrix_verification *v) {
    matrix_verification_info info = {.size = sizeof info};
    if (matrix_verification_get_info(v, &info) != MATRIX_OK || info.size != sizeof info) {
        fprintf(stderr, "the library wrote %zu bytes of a %zu-byte verification info\n", info.size, sizeof info);
        exit(1);
    }
    return info;
}

static void expect_state(matrix_verification *v, matrix_verification_state state, const char *who) {
    matrix_verification_info info = info_of(v);
    if (info.state != state) {
        fprintf(stderr, "%s's flow is in state %d, not %d (cancel code %.*s)\n", who, (int)info.state, (int)state,
                (int)info.cancel_code.len, info.cancel_code.ptr);
        exit(1);
    }
}

static void print_emoji(const char *who, matrix_verification_info info) {
    printf("%s shows", who);
    for (int i = 0; i < 7; i++) {
        printf(" %.*s (%.*s)", (int)info.emoji[i].len, info.emoji[i].ptr, (int)info.emoji_description[i].len,
               info.emoji_description[i].ptr);
    }
    printf(", or %u %u %u\n", info.decimals[0], info.decimals[1], info.decimals[2]);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s URL\n", argv[0]);
        return 2;
    }
    matrix_client *first = start(argv[1]);
    check(first, matrix_client_bootstrap_cross_signing(first, NULL), "bootstrap cross-signing");
    matrix_string version;
    check(first, matrix_client_enable_backup(first, &version), "enable backup");
    matrix_client *second = start(argv[1]);
    matrix_key_status status;
    check(second, matrix_client_key_status(second, &status), "key status");
    if (status.has_master || status.has_self_signing || status.has_user_signing || status.has_backup_key || status.is_backing_up) {
        fprintf(stderr, "a new device holds a key before it asked for any\n");
        return 1;
    }

    matrix_verification *v2 = NULL;
    check(second, matrix_client_request_verification(second, alice, NULL, NULL, &v2), "request verification");
    sync(first);
    if (!matrix_client_has_verification_changes(first) || matrix_client_verification_count(first) != 1) {
        fprintf(stderr, "the first device did not get the request\n");
        return 1;
    }
    matrix_verification *v1 = matrix_client_verification_at(first, 0);
    expect_state(v1, MATRIX_VERIFICATION_REQUESTED, "the first device");
    check(first, matrix_client_accept_verification(first, v1), "accept");
    sync(second);
    expect_state(v2, MATRIX_VERIFICATION_READY, "the second device");
    check(second, matrix_client_start_sas(second, v2), "start");
    sync(first);
    sync(second);
    sync(first);
    sync(second);
    expect_state(v1, MATRIX_VERIFICATION_KEYS_EXCHANGED, "the first device");
    expect_state(v2, MATRIX_VERIFICATION_KEYS_EXCHANGED, "the second device");
    matrix_verification_info i1 = info_of(v1);
    matrix_verification_info i2 = info_of(v2);
    print_emoji("the first device", i1);
    print_emoji("the second device", i2);
    if (!i1.has_sas || memcmp(i1.emoji_index, i2.emoji_index, sizeof i1.emoji_index) != 0 ||
        memcmp(i1.decimals, i2.decimals, sizeof i1.decimals) != 0) {
        fprintf(stderr, "the two devices show different emoji\n");
        return 1;
    }

    check(second, matrix_client_confirm_sas(second, v2), "confirm");
    sync(first);
    check(first, matrix_client_confirm_sas(first, v1), "confirm");
    sync(second);
    sync(first);
    expect_state(v1, MATRIX_VERIFICATION_DONE, "the first device");
    expect_state(v2, MATRIX_VERIFICATION_DONE, "the second device");

    matrix_verification_info done = info_of(v1);
    char other[64];
    snprintf(other, sizeof other, "%.*s", (int)done.other_device.len, done.other_device.ptr);
    matrix_trust trust;
    check(first, matrix_client_device_trust(first, alice, other, &trust), "device trust");
    printf("the first device trusts %s as %d\n", other, (int)trust);
    if (trust != MATRIX_TRUST_VERIFIED) return 1;
    done = info_of(v2);
    snprintf(other, sizeof other, "%.*s", (int)done.other_device.len, done.other_device.ptr);
    check(second, matrix_client_device_trust(second, alice, other, &trust), "device trust");
    printf("the second device trusts %s as %d\n", other, (int)trust);
    if (trust != MATRIX_TRUST_VERIFIED) return 1;

    /* The second device asked the first for alice's private keys. */
    sync(first);
    sync(second);
    matrix_user_trust user;
    check(second, matrix_client_user_trust(second, alice, &user), "user trust");
    printf("the second device trusts alice's identity as %d\n", (int)user);
    if (user != MATRIX_USER_TRUST_VERIFIED) return 1;
    check(second, matrix_client_key_status(second, &status), "key status");
    uint64_t unbacked = 0;
    check(second, matrix_client_count_unbacked_keys(second, &unbacked), "count unbacked keys");
    printf("the second device holds the master key %d, the self-signing key %d, the user-signing key %d and the backup key %d, backs up %d, and lacks %llu room keys in the backup\n",
           status.has_master, status.has_self_signing, status.has_user_signing, status.has_backup_key, status.is_backing_up,
           (unsigned long long)unbacked);
    if (!status.has_master || !status.has_self_signing || !status.has_user_signing || !status.has_backup_key || !status.is_backing_up || unbacked != 0) return 1;

    matrix_client_free(first);
    matrix_client_free(second);
    printf("both devices showed the same emoji, and each now trusts the other\n");
    return 0;
}

/*
 * Two clients exchange messages in an encrypted room through the C API
 * alone: alice sends, bob's client decrypts it, and bob answers. Each
 * client has a pickle key, and so a device for end-to-end encryption.
 * tests/c/run.sh builds it against the installed header and library and
 * runs it against the fake homeserver, whose "!vault:fake.local" is
 * encrypted and holds alice and bob.
 *
 *     e2ee URL
 */
#include <matrix-sdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *vault_id = "!vault:fake.local";

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

static bool contains(matrix_string s, const char *needle) {
    size_t n = strlen(needle);
    for (size_t i = 0; i + n <= s.len; i++) {
        if (memcmp(s.ptr + i, needle, n) == 0) return true;
    }
    return false;
}

/* A client of user, logged in, after its first sync, which puts its keys
 * on the server. */
static matrix_client *start(const char *url, const char *user, const char *password) {
    matrix_client_options options = {0};
    options.homeserver = url;
    options.pickle_key = (const uint8_t *)user;
    options.pickle_key_len = strlen(user);
    matrix_client *client = NULL;
    if (matrix_client_new(&options, &client) != MATRIX_OK) {
        fprintf(stderr, "matrix_client_new failed\n");
        exit(1);
    }
    check(client, matrix_client_login(client, user, password), "login");
    check(client, matrix_client_sync(client, 0), "sync");
    matrix_string curve25519;
    matrix_string ed25519;
    check(client, matrix_client_identity_keys(client, &curve25519, &ed25519), "identity keys");
    printf("%s's device has the keys curve25519:%.*s and ed25519:%.*s\n", user, (int)curve25519.len,
           curve25519.ptr, (int)ed25519.len, ed25519.ptr);
    return client;
}

/* Checks that the newest event of the vault, as who sees it, decrypted to
 * a message holding body. */
static void expect_newest(matrix_client *client, const char *who, const char *body) {
    matrix_room *vault = matrix_client_get_room(client, vault_id);
    matrix_timeline_item item;
    check(client, matrix_room_timeline_item(vault, matrix_room_timeline_len(vault) - 1, &item), "timeline item");
    printf("%s sees %.*s from %.*s, encryption %d: %.*s\n", who, (int)item.type.len, item.type.ptr,
           (int)item.sender.len, item.sender.ptr, (int)item.encryption, (int)item.content.len, item.content.ptr);
    if (!item.is_encrypted || item.encryption != MATRIX_ENCRYPTION_DECRYPTED || !contains(item.content, body)) {
        fprintf(stderr, "%s did not decrypt \"%s\"\n", who, body);
        exit(1);
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s URL\n", argv[0]);
        return 2;
    }
    matrix_client *alice = start(argv[1], "alice", "wonderland");
    matrix_client *bob = start(argv[1], "bob", "builder");

    matrix_string event_id;
    check(alice, matrix_client_send_text(alice, matrix_client_get_room(alice, vault_id), "a secret from C", NULL, &event_id), "send");
    printf("alice sent %.*s\n", (int)event_id.len, event_id.ptr);
    check(bob, matrix_client_sync(bob, 0), "sync");
    expect_newest(bob, "bob", "a secret from C");

    check(bob, matrix_client_send_text(bob, matrix_client_get_room(bob, vault_id), "and one back", NULL, &event_id), "send");
    printf("bob sent %.*s\n", (int)event_id.len, event_id.ptr);
    check(alice, matrix_client_sync(alice, 0), "sync");
    expect_newest(alice, "alice", "and one back");

    matrix_client_free(alice);
    matrix_client_free(bob);
    printf("both decrypted\n");
    return 0;
}

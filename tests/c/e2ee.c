/*
 * Two clients exchange messages in an encrypted room through the C API
 * alone: alice sends, and bob's client decrypts it, from a device it does
 * not know yet: bob's client asks for alice's devices after that sync, and
 * the server holds back her keys. The server sends alice's message again
 * under a new event id, and bob's client refuses it as a replay while the
 * first copy still shows. Then alice's keys reach the server, and bob's
 * next sync checks the message against them and names her device, a
 * change flagged MATRIX_CHANGE_CHECKED. Bob answers, and alice's client,
 * which asked for bob's devices when it sent, names the device the answer
 * came from. A second device of bob, made after every message, holds no
 * key of them and says why: they were sent before it was made, as the
 * fake dates its events in the past. Each client has a pickle key, and so a device for end-to-end
 * encryption. tests/c/run.sh builds it against the installed header and
 * library and runs it against the fake homeserver, whose
 * "!vault:fake.local" is encrypted and holds alice and bob, whose POST
 * /_fake/replay sends a room's newest message again, and whose POST
 * /_fake/hide-keys and /_fake/show-keys hold a user's device keys back
 * from /keys/query and give them back.
 *
 *     e2ee URL
 */
#include <arpa/inet.h>
#include <matrix-sdk.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

/* Checks that the event of the vault at index, as who sees it, decrypted
 * to a message holding body, and names the device it came from when
 * is_device_known says the client knows it. */
static void expect_decrypted(matrix_client *client, size_t index, const char *who, const char *body, bool is_device_known) {
    matrix_room *vault = matrix_client_get_room(client, vault_id);
    matrix_timeline_item item = {.size = sizeof item};
    check(client, matrix_room_timeline_item(vault, index, &item), "timeline item");
    if (item.size != sizeof item) {
        fprintf(stderr, "the library wrote %zu bytes of a %zu-byte item\n", item.size, sizeof item);
        exit(1);
    }
    printf("%s sees %.*s from %.*s on %s%.*s, encryption %d: %.*s\n", who, (int)item.type.len, item.type.ptr,
           (int)item.sender.len, item.sender.ptr, item.has_sender_device ? "device " : "an unknown device",
           (int)item.sender_device.len, item.sender_device.ptr, (int)item.encryption, (int)item.content.len,
           item.content.ptr);
    if (!item.is_encrypted || item.encryption != MATRIX_ENCRYPTION_DECRYPTED || !contains(item.content, body)) {
        fprintf(stderr, "%s did not decrypt \"%s\"\n", who, body);
        exit(1);
    }
    if (item.has_sender_device != is_device_known || (item.sender_device.len != 0) != is_device_known ||
        item.failure != MATRIX_FAILURE_NONE) {
        fprintf(stderr, "%s's item should %s its sender device\n", who, is_device_known ? "name" : "not name");
        exit(1);
    }
}

/* The vault's change in the client's last sync, which must be there. */
static matrix_change vault_change(matrix_client *client) {
    matrix_room *vault = matrix_client_get_room(client, vault_id);
    for (size_t i = 0; i < matrix_client_change_count(client); i++) {
        matrix_change change = {.size = sizeof change};
        check(client, matrix_client_change_at(client, i, &change), "change");
        if (change.room == vault) return change;
    }
    fprintf(stderr, "the sync did not change the vault\n");
    exit(1);
}

static size_t newest(matrix_client *client) {
    return matrix_room_timeline_len(matrix_client_get_room(client, vault_id)) - 1;
}

/* Sends POST path to the fake homeserver at url, http://127.0.0.1:PORT,
 * and fails unless it answers 200. */
static void post(const char *url, const char *path) {
    int port = 0;
    if (sscanf(url, "http://127.0.0.1:%d", &port) != 1) {
        fprintf(stderr, "cannot read the port of %s\n", url);
        exit(1);
    }
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        perror("connect");
        exit(1);
    }
    char request[512];
    int n = snprintf(request, sizeof request,
                     "POST %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", path);
    if (write(fd, request, (size_t)n) != n) {
        perror("write");
        exit(1);
    }
    char response[512];
    ssize_t got = read(fd, response, sizeof response - 1);
    close(fd);
    if (got < 12 || memcmp(response, "HTTP/1.1 200", 12) != 0) {
        fprintf(stderr, "POST %s was refused: %.*s\n", path, (int)(got < 0 ? 0 : got), response);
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

    post(argv[1], "/_fake/hide-keys?user=%40alice%3Afake.local");
    matrix_string event_id;
    check(alice, matrix_client_send_text(alice, matrix_client_get_room(alice, vault_id), "a secret from C", NULL, &event_id), "send");
    printf("alice sent %.*s\n", (int)event_id.len, event_id.ptr);
    check(bob, matrix_client_sync(bob, 0), "sync");
    expect_decrypted(bob, newest(bob), "bob", "a secret from C", false);

    /* The server sends the same ciphertext again as a new event, as a
     * hostile server could. Bob refuses the copy, and the first stays. */
    post(argv[1], "/_fake/replay?room=%21vault%3Afake.local");
    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_timeline_item replay = {.size = sizeof replay};
    check(bob, matrix_room_timeline_item(matrix_client_get_room(bob, vault_id), newest(bob), &replay), "timeline item");
    printf("bob sees the copy %.*s with encryption %d and failure %d\n", (int)replay.event_id.len, replay.event_id.ptr,
           (int)replay.encryption, (int)replay.failure);
    if (replay.encryption != MATRIX_ENCRYPTION_FAILED || replay.failure != MATRIX_FAILURE_REPLAYED || replay.has_sender_device) {
        fprintf(stderr, "bob did not refuse the replay\n");
        return 1;
    }
    expect_decrypted(bob, newest(bob) - 1, "bob", "a secret from C", false);

    /* Alice's keys reach the server, and bob's client checks her message
     * against them in the next sync. */
    post(argv[1], "/_fake/show-keys?user=%40alice%3Afake.local");
    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_change change = vault_change(bob);
    printf("bob's sync checked %u events of the vault, flags %#x\n", change.checked_events, change.what);
    if (!(change.what & MATRIX_CHANGE_CHECKED) || change.checked_events != 1) {
        fprintf(stderr, "bob's sync did not check alice's message\n");
        return 1;
    }
    expect_decrypted(bob, newest(bob) - 1, "bob", "a secret from C", true);

    check(bob, matrix_client_send_text(bob, matrix_client_get_room(bob, vault_id), "and one back", NULL, &event_id), "send");
    printf("bob sent %.*s\n", (int)event_id.len, event_id.ptr);
    check(alice, matrix_client_sync(alice, 0), "sync");
    expect_decrypted(alice, newest(alice), "alice", "and one back", true);

    matrix_client *bob2 = start(argv[1], "bob", "builder");
    matrix_timeline_item waiting = {.size = sizeof waiting};
    check(bob2, matrix_room_timeline_item(matrix_client_get_room(bob2, vault_id), newest(bob2), &waiting), "timeline item");
    printf("bob's second device sees %.*s with encryption %d, missing %d\n", (int)waiting.event_id.len, waiting.event_id.ptr,
           (int)waiting.encryption, (int)waiting.missing);
    if (waiting.encryption != MATRIX_ENCRYPTION_MISSING_SESSION || waiting.missing != MATRIX_MISSING_SENT_BEFORE_DEVICE) {
        fprintf(stderr, "bob's second device did not say the message came before it\n");
        return 1;
    }

    matrix_client_free(alice);
    matrix_client_free(bob);
    matrix_client_free(bob2);
    printf("both decrypted, bob refused the replay and checked alice's device later, alice named bob's device, and bob's new device said why it could not\n");
    return 0;
}

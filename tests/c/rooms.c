/*
 * Rooms through the C API alone: alice makes an encrypted room, invites
 * bob and writes to him before he answers; bob's client sees the invite,
 * joins, and decrypts what she wrote. A second room with a taken alias and
 * a join of an alias that names no room fail with the statuses of their
 * errcodes. Alice says she types, and bob's sync reports it. Bob leaves,
 * which his sync reports, and forgets the room, which his client no longer
 * holds. Each client has a pickle key. tests/c/run.sh builds it against
 * the installed header and library and runs it against the fake
 * homeserver.
 *
 *     rooms URL
 */
#include <matrix-sdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

/* Checks that status is the failure expected, and prints what the server
 * said. */
static void expect_failure(matrix_client *client, matrix_status status, matrix_status expected, const char *what) {
    matrix_string error = matrix_client_last_error(client);
    printf("%s fails with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    if (status != expected) {
        fprintf(stderr, "%s should have failed with status %d\n", what, (int)expected);
        exit(1);
    }
}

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
    return client;
}

static matrix_room_info info_of(matrix_client *client, const matrix_room *room) {
    matrix_room_info info = {.size = sizeof info};
    check(client, matrix_room_get_info(room, &info), "room info");
    return info;
}

/* The flags the latest sync of client reported for room_id, or 0. */
static uint32_t change_of(matrix_client *client, const char *room_id) {
    for (size_t i = 0; i < matrix_client_change_count(client); i++) {
        matrix_change change = {.size = sizeof change};
        check(client, matrix_client_change_at(client, i, &change), "change");
        matrix_room_info info = info_of(client, change.room);
        if (info.id.len == strlen(room_id) && memcmp(info.id.ptr, room_id, info.id.len) == 0) return change.what;
    }
    return 0;
}

static bool contains(matrix_string s, const char *needle) {
    size_t n = strlen(needle);
    for (size_t i = 0; i + n <= s.len; i++) {
        if (memcmp(s.ptr + i, needle, n) == 0) return true;
    }
    return false;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: rooms URL\n");
        return 2;
    }
    matrix_client *alice = start(argv[1], "alice", "wonderland");
    matrix_client *bob = start(argv[1], "bob", "builder");

    matrix_create_room_options options = {.size = sizeof options};
    options.name = "Made in C";
    options.topic = "rooms through the C API";
    matrix_room *room = NULL;
    check(alice, matrix_client_create_room(alice, &options, &room), "create room");
    matrix_room_info info = info_of(alice, room);
    char room_id[128];
    snprintf(room_id, sizeof room_id, "%.*s", (int)info.id.len, info.id.ptr);
    printf("alice made %s, encrypted %d, named %.*s\n", room_id, (int)info.is_encrypted, (int)info.name.len, info.name.ptr);
    if (!info.is_encrypted || info.membership != MATRIX_MEMBERSHIP_JOIN) {
        fprintf(stderr, "a private room should be encrypted and joined\n");
        return 1;
    }

    check(alice, matrix_client_invite(alice, room, "@bob:fake.local", "come and see"), "invite");
    matrix_string event_id;
    check(alice, matrix_client_send_text(alice, room, "written before bob joined", NULL, &event_id), "send");
    printf("alice invited bob and sent %.*s\n", (int)event_id.len, event_id.ptr);

    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_room *invited = matrix_client_get_room(bob, room_id);
    if (invited == NULL || info_of(bob, invited).membership != MATRIX_MEMBERSHIP_INVITE || !(change_of(bob, room_id) & MATRIX_CHANGE_INVITED)) {
        fprintf(stderr, "bob's sync did not bring the invite\n");
        return 1;
    }
    matrix_room *joined = NULL;
    check(bob, matrix_client_join(bob, room_id, NULL, 0, NULL, &joined), "join");
    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_room_info joined_info = info_of(bob, joined);
    printf("bob joined, membership %d, flags %#x, %zu events\n", (int)joined_info.membership, change_of(bob, room_id), joined_info.timeline_len);
    bool found = false;
    for (size_t i = 0; i < joined_info.timeline_len; i++) {
        matrix_timeline_item item = {.size = sizeof item};
        check(bob, matrix_room_timeline_item(joined, i, &item), "timeline item");
        if (item.encryption == MATRIX_ENCRYPTION_DECRYPTED && contains(item.content, "written before bob joined")) found = true;
    }
    if (!found || !(change_of(bob, room_id) & MATRIX_CHANGE_JOINED)) {
        fprintf(stderr, "bob did not join and decrypt alice's message\n");
        return 1;
    }
    printf("bob decrypted the message alice wrote while he was invited\n");

    /* The errors of the specification come through as statuses. */
    matrix_create_room_options lobby = {.size = sizeof lobby};
    lobby.preset = MATRIX_PRESET_PUBLIC_CHAT;
    lobby.alias_name = "c-lobby";
    check(alice, matrix_client_create_room(alice, &lobby, NULL), "create the lobby");
    expect_failure(alice, matrix_client_create_room(alice, &lobby, NULL), MATRIX_ERROR_ROOM_IN_USE, "a second room named #c-lobby");
    expect_failure(bob, matrix_client_join(bob, "#nowhere:fake.local", NULL, 0, NULL, NULL), MATRIX_ERROR_NOT_FOUND, "joining #nowhere");

    check(alice, matrix_client_set_typing(alice, room, true), "typing");
    check(bob, matrix_client_sync(bob, 0), "sync");
    printf("alice types, and bob's sync flags %#x\n", change_of(bob, room_id));
    if (!(change_of(bob, room_id) & MATRIX_CHANGE_TYPING)) {
        fprintf(stderr, "bob's sync did not report alice typing\n");
        return 1;
    }
    check(alice, matrix_client_set_typing(alice, room, false), "stop typing");

    check(bob, matrix_client_leave(bob, joined, "goodbye"), "leave");
    check(bob, matrix_client_sync(bob, 0), "sync");
    printf("bob left, membership %d, flags %#x\n", (int)info_of(bob, joined).membership, change_of(bob, room_id));
    if (info_of(bob, joined).membership != MATRIX_MEMBERSHIP_LEAVE || !(change_of(bob, room_id) & MATRIX_CHANGE_LEFT)) {
        fprintf(stderr, "bob's sync did not report the leave\n");
        return 1;
    }
    check(bob, matrix_client_forget(bob, joined), "forget");
    check(bob, matrix_client_sync(bob, 0), "sync");
    if (matrix_client_get_room(bob, room_id) != NULL) {
        fprintf(stderr, "bob's client still holds the room he forgot\n");
        return 1;
    }
    printf("bob forgot the room, and his client no longer holds it\n");

    matrix_client_free(alice);
    matrix_client_free(bob);
    printf("made, invited, joined, decrypted, typed, left and forgot through the C API\n");
    return 0;
}

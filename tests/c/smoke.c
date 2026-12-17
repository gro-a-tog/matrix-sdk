/*
 * Logs in to a homeserver, syncs, and lists the rooms, through the C API
 * alone; then logs in to a server that never answers, which fails with
 * MATRIX_ERROR_TIMEOUT. tests/c/run.sh builds it against the installed
 * header and library and runs it against the fake homeserver.
 *
 *     smoke URL USER PASSWORD
 */
#include <matrix-sdk.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: %s URL USER PASSWORD\n", argv[0]);
        return 2;
    }
    matrix_client_options options = {0};
    options.homeserver = argv[1];
    matrix_client *client = NULL;
    if (matrix_client_new(&options, &client) != MATRIX_OK) {
        fprintf(stderr, "matrix_client_new failed\n");
        return 1;
    }
    check(client, matrix_client_login(client, argv[2], argv[3]), "login");
    matrix_string user = matrix_client_user_id(client);
    printf("logged in as %.*s\n", (int)user.len, user.ptr);

    check(client, matrix_client_sync(client, 0), "sync");
    printf("first sync changed %zu rooms\n", matrix_client_change_count(client));

    size_t count = matrix_client_room_count(client);
    printf("%zu rooms\n", count);
    for (size_t i = 0; i < count; i++) {
        matrix_room *room = matrix_client_room_at(client, i);
        matrix_room_info info = {.size = sizeof info};
        check(client, matrix_room_get_info(room, &info), "room info");
        matrix_string name;
        check(client, matrix_client_room_display_name(client, room, &name), "display name");
        printf("%.*s  \"%.*s\"  membership=%d encrypted=%s unread=%u events=%zu\n",
               (int)info.id.len, info.id.ptr, (int)name.len, name.ptr, (int)info.membership,
               info.is_encrypted ? "yes" : "no", info.notification_count, info.timeline_len);
    }

    matrix_room *garden = matrix_client_get_room(client, "!garden:fake.local");
    if (garden != NULL) {
        size_t len = matrix_room_timeline_len(garden);
        matrix_timeline_item item = {.size = sizeof item};
        check(client, matrix_room_timeline_item(garden, len - 1, &item), "timeline item");
        printf("newest in the garden: %.*s from %.*s: %.*s\n", (int)item.type.len, item.type.ptr,
               (int)item.sender.len, item.sender.ptr, (int)item.content.len, item.content.ptr);
        matrix_string event_id;
        check(client, matrix_client_send_text(client, garden, "hello from C", NULL, &event_id), "send");
        printf("sent %.*s\n", (int)event_id.len, event_id.ptr);
    }

    matrix_client_free(client);

    /* A socket that listens and accepts nothing: the kernel takes the
     * connection, and no answer ever comes. */
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = 0};
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t address_len = sizeof address;
    if (listener < 0 || bind(listener, (struct sockaddr *)&address, sizeof address) != 0 || listen(listener, 4) != 0 ||
        getsockname(listener, (struct sockaddr *)&address, &address_len) != 0) {
        perror("listen");
        return 1;
    }
    char silent[64];
    snprintf(silent, sizeof silent, "http://127.0.0.1:%d", ntohs(address.sin_port));
    matrix_client_options silent_options = {0};
    silent_options.homeserver = silent;
    silent_options.request_timeout_ms = 200;
    if (matrix_client_new(&silent_options, &client) != MATRIX_OK) {
        fprintf(stderr, "matrix_client_new failed\n");
        return 1;
    }
    matrix_status status = matrix_client_login(client, argv[2], argv[3]);
    matrix_string error = matrix_client_last_error(client);
    printf("a server that never answers: status %d: %.*s\n", (int)status, (int)error.len, error.ptr);
    if (status != MATRIX_ERROR_TIMEOUT || error.len == 0 || strncmp(error.ptr, "no answer", 9) != 0) return 1;
    matrix_client_free(client);
    close(listener);
    return 0;
}

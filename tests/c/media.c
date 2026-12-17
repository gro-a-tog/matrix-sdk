/*
 * Media and push rules through the C API alone. Alice sends a picture
 * with a thumbnail to the garden, and downloads the thumbnail and the
 * picture of that message; she downloads the thumbnail of the garden's
 * avatar into the client's memory, into her own buffer from the cache,
 * and into a file. Bob says alice's name, and her client says the message
 * highlights and counts it. Alice adds a push rule of her own, which
 * makes "pizza" highlight, and then removes it. tests/c/run.sh builds it
 * against the installed header and library and runs it against the fake
 * homeserver, whose "!garden:fake.local" holds alice and bob, and whose
 * mxc://fake.local/rose has a thumbnail.
 *
 *     media URL DIRECTORY
 *
 * The media cache, and the file downloaded, go in DIRECTORY.
 */
#include <matrix-sdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *garden_id = "!garden:fake.local";

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

static void expect(bool ok, const char *what) {
    if (ok) return;
    fprintf(stderr, "expected %s\n", what);
    exit(1);
}

static bool equals(matrix_string s, const void *bytes, size_t len) {
    return s.len == len && memcmp(s.ptr, bytes, len) == 0;
}

static matrix_client *start(const char *url, const char *user, const char *password) {
    matrix_client_options options = {0};
    options.homeserver = url;
    matrix_client *client = NULL;
    if (matrix_client_new(&options, &client) != MATRIX_OK) {
        fprintf(stderr, "matrix_client_new failed\n");
        exit(1);
    }
    check(client, matrix_client_login(client, user, password), "login");
    check(client, matrix_client_sync(client, 0), "sync");
    return client;
}

/* The push actions of the newest event of the garden. */
static matrix_push_actions newest_actions(matrix_client *client, matrix_room *garden) {
    matrix_push_actions actions = {.size = sizeof actions};
    check(client, matrix_client_push_actions(client, garden, matrix_room_timeline_len(garden) - 1, &actions), "push actions");
    return actions;
}

/* What an upload told of how far it went. */
typedef struct heard {
    size_t calls;
    uint64_t sent;
    uint64_t total;
    bool is_rising;
} heard;

static void hear(void *context, uint64_t sent, uint64_t total) {
    heard *h = context;
    if (h->calls > 0 && (sent <= h->sent || total != h->total)) h->is_rising = false;
    h->calls++;
    h->sent = sent;
    h->total = total;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s URL DIRECTORY\n", argv[0]);
        return 2;
    }
    const char *dir = argv[2];
    char path[4096];
    matrix_client *alice = start(argv[1], "alice", "wonderland");
    snprintf(path, sizeof path, "%s/alice.media", dir);
    check(alice, matrix_client_set_media_cache(alice, path, 1 << 20), "set media cache");
    matrix_room *garden = matrix_client_get_room(alice, garden_id);
    expect(garden != NULL, "the garden");

    uint64_t upload_size = 0;
    check(alice, matrix_client_media_config(alice, &upload_size), "media config");
    printf("the server takes uploads of up to %llu bytes\n", (unsigned long long)upload_size);

    /* A picture with a thumbnail. */
    uint8_t picture[3000];
    for (size_t i = 0; i < sizeof picture; i++) picture[i] = (uint8_t)(i * 13);
    static const char thumbnail[] = "a thumbnail from C";
    matrix_attachment attachment = {.size = sizeof attachment};
    attachment.kind = MATRIX_MEDIA_IMAGE;
    attachment.filename = "picture.png";
    attachment.content_type = "image/png";
    attachment.data = picture;
    attachment.data_len = sizeof picture;
    attachment.width = 60;
    attachment.height = 50;
    attachment.thumbnail_data = (const uint8_t *)thumbnail;
    attachment.thumbnail_len = strlen(thumbnail);
    attachment.thumbnail_content_type = "image/png";
    heard progress = {.is_rising = true};
    attachment.progress = hear;
    attachment.progress_context = &progress;
    matrix_string event_id;
    check(alice, matrix_client_send_media(alice, garden, &attachment, NULL, &event_id), "send media");
    printf("sent the picture as %.*s\n", (int)event_id.len, event_id.ptr);
    /* The thumbnail, and then the picture, against the sum of both. */
    uint64_t both = sizeof picture + strlen(thumbnail);
    expect(progress.calls >= 2 && progress.is_rising && progress.total == both && progress.sent == both, "the upload to tell how far it went, rising to the sum of both files");
    printf("the upload told how far it went %zu times, to %llu bytes\n", progress.calls, (unsigned long long)progress.sent);
    check(alice, matrix_client_sync(alice, 0), "sync");
    size_t newest = matrix_room_timeline_len(garden) - 1;
    matrix_string bytes;
    matrix_string content_type;
    check(alice, matrix_client_download_item(alice, garden, newest, 32, 32, &bytes, &content_type), "download the message's thumbnail");
    expect(equals(bytes, thumbnail, strlen(thumbnail)), "the thumbnail sent");
    check(alice, matrix_client_download_item(alice, garden, newest, 0, 0, &bytes, &content_type), "download the message's picture");
    expect(equals(bytes, picture, sizeof picture), "the picture sent");
    expect(equals(content_type, "image/png", 9), "image/png");
    printf("downloaded the message's thumbnail and picture, %zu bytes\n", bytes.len);

    /* The avatar's thumbnail: from the server, then from the cache into a
     * buffer of the caller's, then into a file. */
    static const char rose[] = "\x89PNG\r\n\x1a\nsmall rose";
    check(alice, matrix_client_download(alice, "mxc://fake.local/rose", 32, 32, &bytes, &content_type), "download a thumbnail");
    expect(equals(bytes, rose, strlen(rose)), "the rose's thumbnail");
    uint8_t buffer[64];
    size_t size = 0;
    check(alice, matrix_client_download_to_buffer(alice, "mxc://fake.local/rose", 32, 32, buffer, sizeof buffer, &size, &content_type), "download a thumbnail into a buffer");
    expect(size == strlen(rose) && memcmp(buffer, rose, size) == 0, "the rose's thumbnail in the buffer");
    expect(matrix_client_download_to_buffer(alice, "mxc://fake.local/rose", 32, 32, buffer, 4, &size, NULL) == MATRIX_ERROR_BUFFER_TOO_SMALL, "a buffer too small");
    snprintf(path, sizeof path, "%s/rose.png", dir);
    check(alice, matrix_client_download_to_file(alice, "mxc://fake.local/rose", 32, 32, path, &content_type), "download a thumbnail into a file");
    FILE *file = fopen(path, "rb");
    expect(file != NULL, "the file");
    size = fread(buffer, 1, sizeof buffer, file);
    fclose(file);
    expect(size == strlen(rose) && memcmp(buffer, rose, size) == 0, "the rose's thumbnail in the file");
    printf("downloaded the rose's thumbnail, %zu bytes, %.*s\n", size, (int)content_type.len, content_type.ptr);

    /* Bob says alice's name: it highlights. */
    matrix_client *bob = start(argv[1], "bob", "builder");
    matrix_room *bob_garden = matrix_client_get_room(bob, garden_id);
    check(bob, matrix_client_send_text(bob, bob_garden, "are you there, alice?", NULL, NULL), "send");
    check(alice, matrix_client_sync(alice, 0), "sync");
    matrix_push_actions actions = newest_actions(alice, garden);
    expect(actions.notify && actions.highlight && actions.has_sound, "a highlight with a sound");
    printf("bob's message notifies=%d highlights=%d sound=%.*s\n", actions.notify, actions.highlight, (int)actions.sound.len, actions.sound.ptr);
    matrix_room_info info = {.size = sizeof info};
    check(alice, matrix_room_get_info(garden, &info), "room info");
    expect(info.size == sizeof info, "every field filled");
    expect(info.push_highlight_count >= 1 && info.push_notification_count >= info.push_highlight_count, "the garden counts the highlight");
    printf("the garden counts %u notifications and %u highlights, the server %u and %u\n",
           info.push_notification_count, info.push_highlight_count, info.notification_count, info.highlight_count);

    /* A rule of alice's own. */
    check(alice, matrix_client_set_push_rule(alice, MATRIX_PUSH_RULE_CONTENT, "pizza", "{\"pattern\":\"pizza\",\"actions\":[\"notify\",{\"set_tweak\":\"highlight\"}]}", NULL, NULL), "set a push rule");
    check(alice, matrix_client_sync(alice, 0), "sync");
    check(bob, matrix_client_send_text(bob, bob_garden, "pizza tonight", NULL, NULL), "send");
    check(alice, matrix_client_sync(alice, 0), "sync");
    actions = newest_actions(alice, garden);
    expect(actions.highlight && !actions.has_sound, "the user's rule highlights with no sound");
    check(alice, matrix_client_set_push_rule_enabled(alice, MATRIX_PUSH_RULE_CONTENT, "pizza", false), "turn a push rule off");
    check(alice, matrix_client_delete_push_rule(alice, MATRIX_PUSH_RULE_CONTENT, "pizza"), "delete a push rule");
    expect(matrix_client_delete_push_rule(alice, MATRIX_PUSH_RULE_CONTENT, "pizza") == MATRIX_ERROR_NOT_FOUND, "the rule gone");
    printf("the user's pizza rule highlighted, and is gone\n");

    matrix_client_free(bob);
    matrix_client_free(alice);
    return 0;
}

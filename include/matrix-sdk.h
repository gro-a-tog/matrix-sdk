/*
 * matrix-sdk: a Matrix client library, for C and every language that
 * calls C.
 *
 * A client is one account on one homeserver. It keeps its session, its
 * rooms and their timelines in a SQLite store, so that a program shows its
 * rooms before the first sync returns.
 *
 * Given a pickle key, a client is also a device of end-to-end encryption:
 * it decrypts the events of encrypted rooms as they come, and encrypts
 * what it sends there. It keeps its keys and sessions in the store,
 * encrypted with the pickle key. Every other device counts as
 * unverified.
 *
 * Strings that the library returns are borrowed: a matrix_string points
 * into memory the client owns, is not terminated by a zero byte, and stays
 * valid until the next call that takes the client. Print one with
 * printf("%.*s", (int)s.len, s.ptr). Strings passed in end with a zero
 * byte and are copied when the client keeps them.
 *
 * One client is used by one thread at a time. Every call that talks to the
 * server blocks until the server answers.
 *
 * Each struct the library fills starts with size_t size, which the caller
 * sets to the size of the struct before the call, as in
 * matrix_timeline_item item = { .size = sizeof item };
 * The library writes no more than that and sets size to how much it
 * wrote. A struct grows only at its end, so a program built with an older
 * header works with a newer library, which leaves the fields it does not
 * know of alone, and a program built with a newer header learns from size
 * which fields an older library filled.
 */
#ifndef MATRIX_SDK_H
#define MATRIX_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct matrix_client matrix_client;

/* A room. It lives as long as its client. */
typedef struct matrix_room matrix_room;

typedef enum matrix_status {
    MATRIX_OK = 0,
    MATRIX_ERROR_OUT_OF_MEMORY = 1,
    MATRIX_ERROR_INVALID_ARGUMENT = 2,
    /* No homeserver is known: pass one in the options, or discover it. */
    MATRIX_ERROR_NO_HOMESERVER = 3,
    /* No session: log in first. */
    MATRIX_ERROR_NOT_LOGGED_IN = 4,
    /* The server does not know the access token. */
    MATRIX_ERROR_UNAUTHORIZED = 5,
    MATRIX_ERROR_FORBIDDEN = 6,
    MATRIX_ERROR_NOT_FOUND = 7,
    MATRIX_ERROR_RATE_LIMITED = 8,
    /* The server failed, or answered in a way the client cannot read. */
    MATRIX_ERROR_SERVER = 9,
    MATRIX_ERROR_NETWORK = 10,
    MATRIX_ERROR_STORE = 11,
    MATRIX_ERROR_OTHER = 12,
    /* The room is encrypted, and the client was made with no pickle
     * key. */
    MATRIX_ERROR_NO_ENCRYPTION = 13,
    /* The store's keys do not open with the pickle key given. */
    MATRIX_ERROR_BAD_PICKLE_KEY = 14
} matrix_status;

typedef struct matrix_string {
    const char *ptr;
    size_t len;
} matrix_string;

/* Zero for every field gives the defaults. */
typedef struct matrix_client_options {
    /* The file of the store. NULL keeps the store in memory. */
    const char *store_path;
    /* The homeserver's URL, until the store or matrix_client_discover
     * names one. */
    const char *homeserver;
    /* How many events of each room a sync brings at most. 0 means 50. */
    uint32_t timeline_limit;
    /* Load every member of a room, not only those who sent the events a
     * sync brings. */
    bool load_all_members;
    /* Let the store skip the wait for the disk at each commit: a crash of
     * the machine may lose the last sync, which the next sync brings
     * again. */
    bool relaxed_durability;
    /* The key that encrypts the device's keys and sessions in the store,
     * pickle_key_len bytes, which the client copies. NULL leaves
     * end-to-end encryption off: encrypted events stay encrypted, and
     * sending to an encrypted room fails with MATRIX_ERROR_NO_ENCRYPTION.
     * The same key must open the same store each time. */
    const uint8_t *pickle_key;
    size_t pickle_key_len;
} matrix_client_options;

/* Opens the store and reads the session and the rooms from it. */
matrix_status matrix_client_new(const matrix_client_options *options, matrix_client **client);
void matrix_client_free(matrix_client *client);

/* The last failure, for a person to read: the server's errcode and
 * message, or the name of the error. */
matrix_string matrix_client_last_error(const matrix_client *client);

/* Finds the homeserver of server_name, such as "example.org", through its
 * .well-known file. */
matrix_status matrix_client_discover(matrix_client *client, const char *server_name);
matrix_status matrix_client_login(matrix_client *client, const char *user, const char *password);
matrix_status matrix_client_logout(matrix_client *client);
bool matrix_client_is_logged_in(const matrix_client *client);
matrix_string matrix_client_user_id(const matrix_client *client);
/* The device's identity keys in unpadded base64, once the client has a
 * session and a pickle key. Either pointer may be NULL. */
matrix_status matrix_client_identity_keys(matrix_client *client, matrix_string *curve25519, matrix_string *ed25519);

/* What changed in a room. */
enum {
    /* The room is new to the client, or the user joined it. */
    MATRIX_CHANGE_JOINED = 1u << 0,
    MATRIX_CHANGE_INVITED = 1u << 1,
    MATRIX_CHANGE_LEFT = 1u << 2,
    /* The timeline gained events. */
    MATRIX_CHANGE_TIMELINE = 1u << 3,
    /* The server skipped events: the timeline holds only the newest, and
     * paging back fills the gap. */
    MATRIX_CHANGE_TIMELINE_RESET = 1u << 4,
    /* The name, topic, avatar, alias or encryption. */
    MATRIX_CHANGE_STATE = 1u << 5,
    MATRIX_CHANGE_MEMBERS = 1u << 6,
    MATRIX_CHANGE_RECEIPTS = 1u << 7,
    MATRIX_CHANGE_TYPING = 1u << 8,
    MATRIX_CHANGE_UNREAD = 1u << 9,
    MATRIX_CHANGE_ACCOUNT_DATA = 1u << 10,
    /* Events the timeline held encrypted decrypted, as their room key
     * came. */
    MATRIX_CHANGE_DECRYPTED = 1u << 11,
    /* Events that wait for their room key learnt that its sender withheld
     * it: their item's withheld says why. */
    MATRIX_CHANGE_WITHHELD = 1u << 12,
    /* Decrypted events whose room key came from a device the client did
     * not know had the device checked once its keys came: each names its
     * sender_device now, or failed as MATRIX_FAILURE_MISMATCHED when the
     * device's keys showed the key forged. */
    MATRIX_CHANGE_CHECKED = 1u << 13
};

typedef struct matrix_change {
    size_t size;
    matrix_room *room;
    /* MATRIX_CHANGE_ flags. */
    uint32_t what;
    /* How many events the timeline gained. */
    uint32_t new_events;
    /* How many stored events decrypted as their room key came, in the
     * timeline or, for a room whose timeline does not hold them, in the
     * store alone. */
    uint32_t decrypted_events;
    /* How many decrypted events had their sender's device checked. */
    uint32_t checked_events;
} matrix_change;

/* Asks the server for what happened since the last sync and files it.
 * With a timeout, the server holds the request until something happens or
 * the time passes. The changes stay readable until the next sync. */
matrix_status matrix_client_sync(matrix_client *client, uint32_t timeout_ms);
size_t matrix_client_change_count(const matrix_client *client);
matrix_status matrix_client_change_at(const matrix_client *client, size_t index, matrix_change *change);

size_t matrix_client_room_count(const matrix_client *client);
/* NULL when index is past the last room. */
matrix_room *matrix_client_room_at(const matrix_client *client, size_t index);
/* NULL when the client knows no such room. */
matrix_room *matrix_client_get_room(const matrix_client *client, const char *room_id);

typedef enum matrix_membership {
    MATRIX_MEMBERSHIP_JOIN = 0,
    MATRIX_MEMBERSHIP_INVITE = 1,
    MATRIX_MEMBERSHIP_LEAVE = 2,
    MATRIX_MEMBERSHIP_KNOCK = 3,
    MATRIX_MEMBERSHIP_BAN = 4
} matrix_membership;

typedef struct matrix_room_info {
    size_t size;
    matrix_string id;
    /* Empty when the room has none. */
    matrix_string name;
    matrix_string topic;
    matrix_string avatar_url;
    matrix_string canonical_alias;
    matrix_membership membership;
    /* Its events come encrypted, and a client with a pickle key decrypts
     * them. */
    bool is_encrypted;
    uint32_t joined_member_count;
    uint32_t invited_member_count;
    uint32_t notification_count;
    uint32_t highlight_count;
    size_t timeline_len;
} matrix_room_info;

matrix_status matrix_room_get_info(const matrix_room *room, matrix_room_info *info);
/* The name to show: the room's name, its alias, or its members' names. */
matrix_status matrix_client_room_display_name(matrix_client *client, const matrix_room *room, matrix_string *name);

/* Reads a room's members and receipts from the store, once. */
matrix_status matrix_client_load_room(matrix_client *client, matrix_room *room);

typedef enum matrix_send_state {
    /* An event from the server. */
    MATRIX_SEND_STATE_REMOTE = 0,
    MATRIX_SEND_STATE_SENDING = 1,
    MATRIX_SEND_STATE_SENT = 2,
    MATRIX_SEND_STATE_FAILED = 3
} matrix_send_state;

typedef enum matrix_encryption {
    /* The event came in the clear. */
    MATRIX_ENCRYPTION_NONE = 0,
    /* It came encrypted, and type and content are what it decrypted to. */
    MATRIX_ENCRYPTION_DECRYPTED = 1,
    /* It came encrypted, and waits for the room key that decrypts it, or
     * for a client with a pickle key. */
    MATRIX_ENCRYPTION_MISSING_SESSION = 2,
    /* It came encrypted and will not decrypt. */
    MATRIX_ENCRYPTION_FAILED = 3
} matrix_encryption;

/* Why an event of MATRIX_ENCRYPTION_FAILED will not decrypt. */
typedef enum matrix_failure {
    MATRIX_FAILURE_NONE = 0,
    /* Its algorithm is not m.megolm.v1.aes-sha2. */
    MATRIX_FAILURE_UNSUPPORTED_ALGORITHM = 1,
    /* Its content lacks a field. */
    MATRIX_FAILURE_BAD_EVENT = 2,
    /* Its room key belongs to another room or sender, or came from a
     * device that claimed another device's keys. */
    MATRIX_FAILURE_MISMATCHED = 3,
    /* The message failed its signature or MAC. */
    MATRIX_FAILURE_BAD_MESSAGE = 4,
    /* Another event decrypted the same message of its room key before:
     * the server sent an old message again. */
    MATRIX_FAILURE_REPLAYED = 5
} matrix_failure;

/* Why the sender withheld the room key that an event of
 * MATRIX_ENCRYPTION_MISSING_SESSION waits for, as the code of an
 * m.room_key.withheld notice says. */
typedef enum matrix_withheld {
    /* No notice came. */
    MATRIX_WITHHELD_NONE = 0,
    /* m.blacklisted: the sender refuses this device. */
    MATRIX_WITHHELD_BLACKLISTED = 1,
    /* m.unverified: the sender shares only with verified devices. */
    MATRIX_WITHHELD_UNVERIFIED = 2,
    /* m.unauthorised: this device may not have the key. */
    MATRIX_WITHHELD_UNAUTHORISED = 3,
    /* m.unavailable: the sender does not have the key. */
    MATRIX_WITHHELD_UNAVAILABLE = 4,
    /* m.no_olm: the sender could not start an Olm session with this
     * device, as when the server held no one-time key for it. */
    MATRIX_WITHHELD_NO_OLM = 5,
    /* A code the specification does not name. */
    MATRIX_WITHHELD_OTHER = 6
} matrix_withheld;

typedef enum matrix_relation {
    MATRIX_RELATION_NONE = 0,
    /* A reaction. */
    MATRIX_RELATION_ANNOTATION = 1,
    /* An edit. */
    MATRIX_RELATION_REPLACE = 2,
    MATRIX_RELATION_THREAD = 3,
    MATRIX_RELATION_REPLY = 4,
    MATRIX_RELATION_OTHER = 5
} matrix_relation;

typedef struct matrix_timeline_item {
    size_t size;
    /* Empty for a message still being sent. */
    matrix_string event_id;
    matrix_string type;
    matrix_string sender;
    matrix_string state_key;
    bool has_state_key;
    /* The content as JSON. */
    matrix_string content;
    /* The whole event as JSON. */
    matrix_string raw;
    /* The id this client sent the event with, or empty. */
    matrix_string transaction_id;
    int64_t origin_server_ts;
    matrix_relation relation;
    /* The event it relates to, and a reaction's key. */
    matrix_string relates_to;
    matrix_string relation_key;
    matrix_send_state send_state;
    bool is_redacted;
    /* The event came encrypted: raw is the event as the server sent it,
     * and encryption says whether type and content are what it decrypted
     * to. */
    bool is_encrypted;
    matrix_encryption encryption;
    /* Why a failed event failed. */
    matrix_failure failure;
    /* Why the sender withheld the room key a waiting event waits for. */
    matrix_withheld withheld;
    /* The device a decrypted event came from. has_sender_device is false
     * when the client knows no device of the sender that holds the room
     * key's keys, or the event did not decrypt. The client asks for the
     * sender's devices after the sync that brought such an event, and a
     * change with MATRIX_CHANGE_CHECKED reports what their keys said. */
    matrix_string sender_device;
    bool has_sender_device;
} matrix_timeline_item;

/* The items of a room's timeline, oldest first. */
size_t matrix_room_timeline_len(const matrix_room *room);
matrix_status matrix_room_timeline_item(const matrix_room *room, size_t index, matrix_timeline_item *item);

/* Adds up to limit older events to the front of the timeline, from the
 * store and then from the server. is_start says that the timeline reaches
 * the room's creation. */
matrix_status matrix_client_paginate_back(matrix_client *client, matrix_room *room, uint32_t limit, uint32_t *count, bool *is_start);

/* Sends a text message. The timeline shows it at once as sending. A NULL
 * transaction_id makes a new one; passing the id of a send that failed
 * makes the server keep one event however often it is retried. */
matrix_status matrix_client_send_text(matrix_client *client, matrix_room *room, const char *body, const char *transaction_id, matrix_string *event_id);
matrix_status matrix_client_react(matrix_client *client, matrix_room *room, const char *event_id, const char *key, matrix_string *reaction_id);
/* reason may be NULL. */
matrix_status matrix_client_redact(matrix_client *client, matrix_room *room, const char *event_id, const char *reason, matrix_string *redaction_id);
matrix_status matrix_client_send_read_receipt(matrix_client *client, matrix_room *room, const char *event_id);

/* Downloads the media of an mxc:// URI. With width and height not zero, a
 * thumbnail of about that size. The bytes stay valid until the next
 * call. */
matrix_status matrix_client_download(matrix_client *client, const char *uri, uint32_t width, uint32_t height, matrix_string *bytes, matrix_string *content_type);

#ifdef __cplusplus
}
#endif

#endif

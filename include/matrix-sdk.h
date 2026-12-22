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
 * encrypted with the pickle key. It trusts a device that it verified by
 * emoji, or that the cross-signing keys of a user it verified signed;
 * see "Trust" below.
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
    MATRIX_ERROR_BAD_PICKLE_KEY = 14,
    /* An encrypted attachment's ciphertext is not the one its event
     * hashed: it was changed, and none of it was decrypted. */
    MATRIX_ERROR_HASH_MISMATCH = 15,
    /* The caller's buffer cannot hold the download. */
    MATRIX_ERROR_BUFFER_TOO_SMALL = 16,
    /* The recovery key or passphrase does not open secret storage. */
    MATRIX_ERROR_WRONG_KEY = 17,
    /* The server's key backup is not one the user's keys vouch for, or
     * the client lacks its key. */
    MATRIX_ERROR_UNTRUSTED = 18,
    /* The step does not fit the verification's state. */
    MATRIX_ERROR_WRONG_STATE = 19,
    /* The server could not take the request as written: a field missing
     * or of the wrong kind (M_BAD_JSON, M_INVALID_PARAM and their kin), or
     * a call the room's state does not allow, such as forgetting a room
     * the user is still in. */
    MATRIX_ERROR_BAD_REQUEST = 20,
    /* M_ROOM_IN_USE: the alias a new room asked for is taken. */
    MATRIX_ERROR_ROOM_IN_USE = 21,
    /* M_INVALID_ROOM_STATE: the state a new room asked for is not
     * allowed, such as its own m.room.create. */
    MATRIX_ERROR_INVALID_ROOM_STATE = 22,
    /* M_UNSUPPORTED_ROOM_VERSION: the server does not make rooms of the
     * version asked for. */
    MATRIX_ERROR_UNSUPPORTED_ROOM_VERSION = 23,
    /* The server sent or took nothing for the request timeout: it is down
     * or slow, or a server on plain HTTP was asked over https and waits
     * for the rest of a TLS handshake. matrix_client_last_error says
     * which. */
    MATRIX_ERROR_TIMEOUT = 24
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
    /* How long a request waits for the server, at each read of what it
     * answers and each write of what it sends, before it fails with
     * MATRIX_ERROR_TIMEOUT. A sync waits its own timeout more. 0 means
     * 30,000. */
    uint32_t request_timeout_ms;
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
    MATRIX_CHANGE_CHECKED = 1u << 13,
    /* The room's power levels or its create event came anew: ask
     * matrix_client_room_power_levels again. */
    MATRIX_CHANGE_POWER_LEVELS = 1u << 14,
    /* Events that wait for their room key learnt anew why: a key came
     * that reaches only later messages, and their item's missing says
     * MATRIX_MISSING_UNKNOWN_MESSAGE_INDEX. */
    MATRIX_CHANGE_MISSING = 1u << 15,
    /* A state event came of a type that no other flag speaks for. */
    MATRIX_CHANGE_OTHER_STATE = 1u << 16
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
    /* The server's counts of the events that notify, and of those that
     * highlight, since the user last read the room. */
    uint32_t notification_count;
    uint32_t highlight_count;
    size_t timeline_len;
    /* The same counts by the user's push rules, as this client evaluates
     * them, also for the events that decrypted, which the server cannot
     * read. They count the events after the user's latest receipt or
     * their own latest event. */
    uint32_t push_notification_count;
    uint32_t push_highlight_count;
} matrix_room_info;

matrix_status matrix_room_get_info(const matrix_room *room, matrix_room_info *info);
/* The name to show: the room's name, its alias, or its members' names. */
matrix_status matrix_client_room_display_name(matrix_client *client, const matrix_room *room, matrix_string *name);

/* Reads a room's members and receipts from the store, once. */
matrix_status matrix_client_load_room(matrix_client *client, matrix_room *room);

/* A member of a room, as its latest m.room.member event says. A room
 * holds the members a sync brought, or, after matrix_client_load_room,
 * all it stored. */
typedef struct matrix_member {
    size_t size;
    matrix_string user_id;
    /* Empty when the member has none. */
    matrix_string display_name;
    matrix_string avatar_url;
    matrix_membership membership;
    /* Who changed the membership: who invited, kicked or banned the
     * member, or lifted the ban. Empty when the member changed it
     * themself. */
    matrix_string sender;
} matrix_member;

size_t matrix_room_member_count(const matrix_room *room);
/* MATRIX_ERROR_INVALID_ARGUMENT when index is past the last member. */
matrix_status matrix_room_member_at(const matrix_room *room, size_t index, matrix_member *member);
/* MATRIX_ERROR_NOT_FOUND when the room holds no such member. */
matrix_status matrix_room_get_member(const matrix_room *room, const char *user_id, matrix_member *member);

/* Who invited the user to a room they are invited to, as the invite's
 * member event says. A room read from the store knows it once
 * matrix_client_load_room read its members. MATRIX_ERROR_NOT_FOUND when
 * the user is not invited, or the invite did not say. */
matrix_status matrix_client_room_inviter(matrix_client *client, const matrix_room *room, matrix_string *inviter);

/* The level of a creator of a room of version 12 or later, who outranks
 * every level. */
#define MATRIX_POWER_LEVEL_INFINITE INT64_MAX

/* A room's m.room.power_levels, with the specification's defaults for
 * what it leaves out, or for a room without one. */
typedef struct matrix_power_levels {
    size_t size;
    /* The level of a user the event does not name. */
    int64_t users_default;
    /* The level an event needs that the event does not name, and a state
     * event. */
    int64_t events_default;
    int64_t state_default;
    /* The levels the actions need. */
    int64_t invite;
    int64_t kick;
    int64_t ban;
    int64_t redact;
    /* The room has an m.room.power_levels event. Without one, a creator
     * has level 100 and everyone else 0. */
    bool has_event;
    /* The room's version gives its creators MATRIX_POWER_LEVEL_INFINITE. */
    bool has_privileged_creators;
} matrix_power_levels;

typedef enum matrix_action {
    /* Ban the user named, or anyone for a NULL argument. */
    MATRIX_ACTION_BAN = 0,
    MATRIX_ACTION_UNBAN = 1,
    MATRIX_ACTION_KICK = 2,
    MATRIX_ACTION_INVITE = 3,
    /* Redact an event of one's own. */
    MATRIX_ACTION_REDACT_OWN = 4,
    /* Redact another user's event. */
    MATRIX_ACTION_REDACT_OTHER = 5,
    /* Send a message event of the type named. */
    MATRIX_ACTION_SEND_MESSAGE = 6,
    /* Send a state event of the type named. */
    MATRIX_ACTION_SEND_STATE = 7,
    /* Notify the room with the key named, such as "room" for @room. */
    MATRIX_ACTION_NOTIFY = 8
} matrix_action;

/* The power levels read from the store once, and again after a sync
 * changed them. */
matrix_status matrix_client_room_power_levels(matrix_client *client, matrix_room *room, matrix_power_levels *levels);
matrix_status matrix_client_room_power_level(matrix_client *client, matrix_room *room, const char *user_id, int64_t *level);
/* Whether user_id may do action in the room, by the specification's
 * rules: kicking, banning or lifting a ban also needs a level above the
 * target's. The argument names the target user, which may be NULL, or the
 * event type or notification key the action needs, which may not.
 * MATRIX_ERROR_INVALID_ARGUMENT when it is missing. */
matrix_status matrix_client_room_allows(matrix_client *client, matrix_room *room, const char *user_id,
    matrix_action action, const char *argument, bool *allowed);

/* A user's profile. Its strings are empty when the user set none. */
typedef struct matrix_profile {
    size_t size;
    matrix_string display_name;
    /* An mxc:// URI. */
    matrix_string avatar_url;
} matrix_profile;

/* Asks the server for the profile of user_id. MATRIX_ERROR_NOT_FOUND when
 * it knows none, and MATRIX_ERROR_FORBIDDEN when it will not tell. A call
 * for the user's own profile also keeps it. */
matrix_status matrix_client_fetch_profile(matrix_client *client, const char *user_id, matrix_profile *profile);
/* The user's own profile, as the newest of their joins and profile calls
 * said, kept in the store. */
matrix_status matrix_client_get_profile(const matrix_client *client, matrix_profile *profile);
/* Whether the last sync changed the user's own profile. */
bool matrix_client_has_profile_change(const matrix_client *client);

typedef enum matrix_send_state {
    /* An event from the server. */
    MATRIX_SEND_STATE_REMOTE = 0,
    MATRIX_SEND_STATE_SENDING = 1,
    MATRIX_SEND_STATE_SENT = 2,
    MATRIX_SEND_STATE_FAILED = 3
} matrix_send_state;

typedef enum matrix_encryption {
    /* The event came in the clear, or a redaction left nothing of it to
     * decrypt. */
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

/* Why an event of MATRIX_ENCRYPTION_MISSING_SESSION waits, which tells
 * what may yet bring its room key. A sender who withheld the key says so
 * in withheld beside it. */
typedef enum matrix_missing {
    /* The event does not wait. */
    MATRIX_MISSING_NONE = 0,
    /* No key of the session came, though the event was sent after this
     * device was made, or the client does not decrypt. The sender may
     * send the key late, or another device of the user may forward it. */
    MATRIX_MISSING_UNKNOWN_SESSION = 1,
    /* No key of the session came, and the event was sent before this
     * device was made, as its clock read. The key backup or another
     * device of the user can give it. */
    MATRIX_MISSING_SENT_BEFORE_DEVICE = 2,
    /* The device holds the room key only from a later message on, and an
     * older copy of it, from the backup or another device of the user,
     * decrypts this one. */
    MATRIX_MISSING_UNKNOWN_MESSAGE_INDEX = 3
} matrix_missing;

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
    /* The event came encrypted, and a redaction left something of it to
     * decrypt: raw is the event as the server sent it, and encryption says
     * whether type and content are what it decrypted to. */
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
    /* Why a waiting event waits. A key that comes later decrypts it, and
     * the sync's change says MATRIX_CHANGE_DECRYPTED. */
    matrix_missing missing;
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

/* Tells the server whether the user types in the room, which the other
 * members see. Call it on each change to the draft; the client decides
 * when to ask. While the user types, it renews the notice after five
 * seconds and sends nothing in between, so the notice of ten seconds never
 * lapses while the user types; it says the user stopped only while a
 * notice it sent has not lapsed. */
matrix_status matrix_client_set_typing(matrix_client *client, matrix_room *room, bool is_typing);

/* Rooms: joining, leaving, inviting, making and forgetting. Each call
 * changes what the client holds of the room as far as the server's answer
 * says; the next sync brings the rest, the room's state and timeline, and
 * reports the membership as a change. */

/* Joins the room id_or_alias, such as "!abc:example.org" or
 * "#lobby:example.org", or accepts the invite to it. via lists via_len
 * servers in the room to join through, for a room the user's server is
 * not in, and may be NULL when via_len is 0. reason may be NULL. *room,
 * when room is not NULL, gets the room. When the invite called the room a
 * direct chat, the room goes into the user's m.direct under the user who
 * invited. */
matrix_status matrix_client_join(matrix_client *client, const char *id_or_alias, const char *const *via, size_t via_len, const char *reason, matrix_room **room);
/* Leaves the room, or declines the invite to it. reason may be NULL. The
 * room's Megolm session for sending goes at once, so that a message after
 * a return starts a new one. The room stays, as left, until
 * matrix_client_forget. */
matrix_status matrix_client_leave(matrix_client *client, matrix_room *room, const char *reason);
/* Invites user_id. reason may be NULL. In an encrypted room the user gets
 * the room's key with the next message. */
matrix_status matrix_client_invite(matrix_client *client, matrix_room *room, const char *user_id, const char *reason);
/* Kicks user_id out of the room, or takes back their invite. reason may be
 * NULL. The server refuses with MATRIX_ERROR_FORBIDDEN a user whose power
 * level is below the kick level or not above the target's, which
 * matrix_client_room_allows with MATRIX_ACTION_KICK tells beforehand, and
 * a target who is not in the room. In an encrypted room the next message
 * starts a new Megolm session, which the target does not get. */
matrix_status matrix_client_kick(matrix_client *client, matrix_room *room, const char *user_id, const char *reason);
/* Bans user_id from the room, whether or not they are in it, so that they
 * cannot join until unbanned. reason may be NULL. The server refuses with
 * MATRIX_ERROR_FORBIDDEN a user whose power level is below the ban level
 * or not above the target's, as MATRIX_ACTION_BAN tells. In an encrypted
 * room the next message starts a new Megolm session, which the target does
 * not get. */
matrix_status matrix_client_ban(matrix_client *client, matrix_room *room, const char *user_id, const char *reason);
/* Lifts the ban of user_id, who may then join again as anyone may. reason
 * may be NULL. The server refuses with MATRIX_ERROR_FORBIDDEN a user whose
 * power level is below the ban or the kick level or not above the
 * target's, as MATRIX_ACTION_UNBAN tells, and a target who is not banned. */
matrix_status matrix_client_unban(matrix_client *client, matrix_room *room, const char *user_id, const char *reason);
/* Forgets a room the user left: the server sends it no more, and the
 * client drops it and its timeline from memory and the store. The room is
 * freed, and the indexes of the rooms after it and of the changes of the
 * latest sync after its own move down by one. */
matrix_status matrix_client_forget(matrix_client *client, matrix_room *room);

/* Who may join a new room and see its history. */
typedef enum matrix_preset {
    /* Those invited join, and see the history from their invite on. */
    MATRIX_PRESET_PRIVATE_CHAT = 0,
    /* As private, and those invited have the creator's power. */
    MATRIX_PRESET_TRUSTED_PRIVATE_CHAT = 1,
    /* Anyone joins, and sees the history from their join on. */
    MATRIX_PRESET_PUBLIC_CHAT = 2
} matrix_preset;

/* Whether a new room's messages are encrypted. An m.room.encryption among
 * the options' initial_state encrypts the room whatever this says. */
typedef enum matrix_room_encryption {
    /* Encrypted unless the preset is public, as Element does. */
    MATRIX_ROOM_ENCRYPTION_DEFAULT = 0,
    MATRIX_ROOM_ENCRYPTION_ON = 1,
    MATRIX_ROOM_ENCRYPTION_OFF = 2
} matrix_room_encryption;

/* A state event that a new room starts with. */
typedef struct matrix_state_event {
    const char *type;
    /* NULL means "". */
    const char *state_key;
    /* The content as JSON. */
    const char *content;
} matrix_state_event;

/* What a new room is. It starts with its size, as matrix_attachment does,
 * and zero, or NULL, for a field means its default. */
typedef struct matrix_create_room_options {
    size_t size;
    matrix_preset preset;
    /* Lists the room in the server's room directory. */
    bool is_listed;
    const char *name;
    const char *topic;
    /* The local part of the room's alias, such as "lobby" for
     * "#lobby:example.org". */
    const char *alias_name;
    /* The users to invite. */
    const char *const *invite;
    size_t invite_len;
    /* The room is a direct chat with those invited, and goes into the
     * user's m.direct under each of them. */
    bool is_direct;
    matrix_room_encryption encryption;
    /* More state the room starts with. */
    const matrix_state_event *initial_state;
    size_t initial_state_len;
    /* NULL means the server's default. */
    const char *room_version;
} matrix_create_room_options;

/* Makes a room, with the user joined and those named invited, and puts it
 * in *room when room is not NULL. options may be NULL for a private,
 * encrypted room. An encrypted room carries m.room.encryption from its
 * creation, and its first message goes out encrypted. */
matrix_status matrix_client_create_room(matrix_client *client, const matrix_create_room_options *options, matrix_room **room);

/* Media. Downloads go through a cache on disk, which keeps each file and
 * thumbnail under a size limit and drops the one used longest ago. A
 * client with a store file keeps its cache beside it, in a directory
 * named after the file with ".media" after it, of 256 MiB; a client with
 * its store in memory keeps none until matrix_client_set_media_cache.
 * Downloads stream from the server or the cache into their destination,
 * so a large file never sits whole in memory, unless the destination is
 * the client's own memory, as for matrix_client_download. */

/* Downloads the media of an mxc:// URI. With width and height not zero, a
 * thumbnail of about that size. The bytes stay valid until the next
 * call. */
matrix_status matrix_client_download(matrix_client *client, const char *uri, uint32_t width, uint32_t height, matrix_string *bytes, matrix_string *content_type);
/* The same into the caller's buffer of capacity bytes, setting size to
 * how many it wrote, or failing with MATRIX_ERROR_BUFFER_TOO_SMALL. */
matrix_status matrix_client_download_to_buffer(matrix_client *client, const char *uri, uint32_t width, uint32_t height, uint8_t *buffer, size_t capacity, size_t *size, matrix_string *content_type);
/* The same into the file at path, which it makes or empties, and removes
 * when the download fails. */
matrix_status matrix_client_download_to_file(matrix_client *client, const char *uri, uint32_t width, uint32_t height, const char *path, matrix_string *content_type);

/* Downloads the file of the message at index of the room's timeline, such
 * as an m.image. An encrypted attachment is decrypted only after the
 * SHA-256 of its whole ciphertext matched its event's: a file that does
 * not match fails with MATRIX_ERROR_HASH_MISMATCH, and no byte of it is
 * written. With width and height not zero, it downloads the thumbnail the
 * message names, or for a file in the clear that names none, one of about
 * that size that the server makes. A message with no file fails with
 * MATRIX_ERROR_NOT_FOUND. */
matrix_status matrix_client_download_item(matrix_client *client, const matrix_room *room, size_t index, uint32_t width, uint32_t height, matrix_string *bytes, matrix_string *content_type);
matrix_status matrix_client_download_item_to_file(matrix_client *client, const matrix_room *room, size_t index, uint32_t width, uint32_t height, const char *path, matrix_string *content_type);

/* Puts the media cache in the directory at path, which the client copies
 * and makes when first needed, under max_bytes. A NULL path or a
 * max_bytes of 0 keeps nothing; an encrypted download then waits for its
 * check in an unnamed file of the working directory. */
matrix_status matrix_client_set_media_cache(matrix_client *client, const char *path, uint64_t max_bytes);

/* The largest upload the server takes, in bytes, or 0 when it sets none. */
matrix_status matrix_client_media_config(matrix_client *client, uint64_t *upload_size);

/* Uploads len bytes of data, and gives the mxc:// URI of the file, valid
 * until the next call. content_type and filename may be NULL. */
matrix_status matrix_client_upload(matrix_client *client, const uint8_t *data, size_t len, const char *content_type, const char *filename, matrix_string *content_uri);
/* The same from the file at path, read as it goes up. */
matrix_status matrix_client_upload_file(matrix_client *client, const char *path, const char *content_type, const char *filename, matrix_string *content_uri);

typedef enum matrix_media_kind {
    MATRIX_MEDIA_IMAGE = 0,
    MATRIX_MEDIA_FILE = 1,
    MATRIX_MEDIA_VIDEO = 2,
    MATRIX_MEDIA_AUDIO = 3
} matrix_media_kind;

/* Hears how far an upload went: sent of its total bytes left for the
 * server. context is the one the caller gave with the function. */
typedef void (*matrix_progress_fn)(void *context, uint64_t sent, uint64_t total);

/* A file to send as a message. It starts with its size, as the structs
 * the library fills do, and a field past the size the caller set counts
 * as zero. Zero, or NULL, for a field means none. */
typedef struct matrix_attachment {
    size_t size;
    matrix_media_kind kind;
    /* What a client that shows no file shows: its name or a caption. NULL
     * takes filename. */
    const char *body;
    const char *filename;
    /* NULL means application/octet-stream. */
    const char *content_type;
    /* The file: the one at path, or when path is NULL, data_len bytes of
     * data. */
    const char *path;
    const uint8_t *data;
    size_t data_len;
    /* The size in pixels of a picture or a video. */
    uint32_t width;
    uint32_t height;
    /* How long a video or a recording lasts. */
    uint64_t duration_ms;
    /* A picture of the file that the caller made, from thumbnail_path or
     * thumbnail_data; none when both are NULL. */
    const char *thumbnail_path;
    const uint8_t *thumbnail_data;
    size_t thumbnail_len;
    /* NULL means image/jpeg. */
    const char *thumbnail_content_type;
    uint32_t thumbnail_width;
    uint32_t thumbnail_height;
    /* Called on the calling thread as the thumbnail and then the file go
     * up, each time more of them left for the server, against the sum of
     * their sizes. The count is of the bytes this process handed to the
     * system, so the system's buffers hold the last of them when the
     * function hears total, before the server answers. NULL calls
     * nothing. */
    matrix_progress_fn progress;
    void *progress_context;
} matrix_attachment;

/* Uploads the attachment, and its thumbnail first, then sends the message
 * that points at them, with their info. In an encrypted room both go up
 * encrypted, each under a key of its own, and the server sees no byte,
 * name or type of either. transaction_id works as for
 * matrix_client_send_text. */
matrix_status matrix_client_send_media(matrix_client *client, matrix_room *room, const matrix_attachment *attachment, const char *transaction_id, matrix_string *event_id);

/* Push rules: the rules of the user's account data m.push_rules, over the
 * server's default rules, as the specification orders them. */

typedef struct matrix_push_actions {
    size_t size;
    /* Whether the event notifies the user. */
    bool notify;
    /* Whether it highlights, as a mention of the user does. */
    bool highlight;
    /* The sound it plays, such as "default" or "ring", when has_sound. */
    matrix_string sound;
    bool has_sound;
} matrix_push_actions;

/* What the push rules decide for the event at index of the room's
 * timeline: for an encrypted event, what it decrypted to. The sync
 * decides for each event it brings; an event read from the store or paged
 * back is decided on the first call. */
matrix_status matrix_client_push_actions(matrix_client *client, matrix_room *room, size_t index, matrix_push_actions *actions);

typedef enum matrix_push_rule_kind {
    MATRIX_PUSH_RULE_OVERRIDE = 0,
    MATRIX_PUSH_RULE_CONTENT = 1,
    MATRIX_PUSH_RULE_ROOM = 2,
    MATRIX_PUSH_RULE_SENDER = 3,
    MATRIX_PUSH_RULE_UNDERRIDE = 4
} matrix_push_rule_kind;

/* Adds or replaces the user's rule of kind with rule_id, through the
 * server's push rules API. rule is its JSON without its id: "actions",
 * and "conditions" for an override or underride rule or "pattern" for a
 * content rule. before or after, either may be NULL, names the rule it
 * goes beside. The next sync brings the rules as the server keeps them. */
matrix_status matrix_client_set_push_rule(matrix_client *client, matrix_push_rule_kind kind, const char *rule_id, const char *rule, const char *before, const char *after);
/* Removes a rule of the user's; a default rule can only be turned off. */
matrix_status matrix_client_delete_push_rule(matrix_client *client, matrix_push_rule_kind kind, const char *rule_id);
matrix_status matrix_client_set_push_rule_enabled(matrix_client *client, matrix_push_rule_kind kind, const char *rule_id, bool enabled);
/* actions is a JSON array, such as ["notify",{"set_tweak":"sound","value":"default"}]. */
matrix_status matrix_client_set_push_rule_actions(matrix_client *client, matrix_push_rule_kind kind, const char *rule_id, const char *actions);

/*
 * Trust.
 *
 * Each user has cross-signing keys: a master key, which stands for the
 * user, and a self-signing key and a user-signing key, which the master
 * key signs. The self-signing key signs the user's own devices, and the
 * user-signing key signs the master keys of the other users the user
 * verified. A device is MATRIX_TRUST_VERIFIED when this device verified
 * it by emoji, or when its user's self-signing key signed it and this
 * device verified that user; MATRIX_TRUST_CROSS_SIGNED when its user's
 * self-signing key signed it but the user is not verified; and
 * MATRIX_TRUST_UNVERIFIED otherwise. This device counts as any other. A
 * device that is not among its user's devices the client knows, one
 * that signed out or one it never saw, is MATRIX_TRUST_UNKNOWN. A master
 * key unlike the one the client first saw is a change, which trusts
 * nothing until the program accepts it.
 */
typedef enum matrix_trust {
    MATRIX_TRUST_UNVERIFIED = 0,
    MATRIX_TRUST_CROSS_SIGNED = 1,
    MATRIX_TRUST_VERIFIED = 2,
    MATRIX_TRUST_UNKNOWN = 3
} matrix_trust;

typedef enum matrix_user_trust {
    /* The user has no cross-signing keys the client knows. */
    MATRIX_USER_TRUST_UNKNOWN = 0,
    MATRIX_USER_TRUST_UNVERIFIED = 1,
    MATRIX_USER_TRUST_VERIFIED = 2,
    /* The user's master key changed since the client first saw it. */
    MATRIX_USER_TRUST_CHANGED = 3
} matrix_user_trust;

/* Makes the user's cross-signing keys, uploads them, and keeps their
 * private halves in the store; this device signs them and they sign it.
 * New keys replace the user's old ones. password, which may be NULL, is
 * for a server that asks the user to prove who they are first. */
matrix_status matrix_client_bootstrap_cross_signing(matrix_client *client, const char *password);
/* Asks the server for the devices and cross-signing keys of user_id and
 * checks every signature; the client follows the user's changes from
 * now on. */
matrix_status matrix_client_query_keys(matrix_client *client, const char *user_id);
matrix_status matrix_client_device_trust(matrix_client *client, const char *user_id, const char *device_id, matrix_trust *trust);
matrix_status matrix_client_user_trust(matrix_client *client, const char *user_id, matrix_user_trust *trust);
/* The trust of the device that sent an event of a room's timeline. For an
 * event that did not come decrypted, has_trust is false. */
matrix_status matrix_client_event_trust(matrix_client *client, const matrix_room *room, size_t index, matrix_trust *trust, bool *has_trust);
/* Takes the master key user_id has now as theirs, after a change. */
matrix_status matrix_client_accept_identity_change(matrix_client *client, const char *user_id);

typedef enum matrix_identity_change_kind {
    /* The user's master key is not the one the client first saw. */
    MATRIX_IDENTITY_MASTER_KEY_CHANGED = 0,
    /* A signature between the user's master key and one of its keys or
     * devices does not hold. */
    MATRIX_IDENTITY_BROKEN_CHAIN = 1,
    /* The trust of the user, or of one of the user's devices, reads
     * otherwise than before: another device verified the user, the user's
     * self-signing key signed a device, or a device came or went. */
    MATRIX_IDENTITY_TRUST_CHANGED = 2
} matrix_identity_change_kind;

typedef struct matrix_identity_change {
    size_t size;
    matrix_string user_id;
    matrix_identity_change_kind kind;
} matrix_identity_change;

/* The identity changes the last sync or matrix_client_query_keys found,
 * readable until the next of either. */
size_t matrix_client_identity_change_count(const matrix_client *client);
matrix_status matrix_client_identity_change_at(const matrix_client *client, size_t index, matrix_identity_change *change);

/*
 * Verification by emoji: m.sas.v1, over to-device messages between two
 * devices, or in a room between two users. One side requests; the other
 * accepts; once both are ready, either starts; after the keys are
 * exchanged, both show the same seven emoji, and each person confirms
 * that they match, or says they do not. Each sync carries the other
 * side's steps; a sync that moved a flow says so in
 * matrix_client_has_verification_changes. A flow that ends well marks
 * the other device, and the other user when verified in a room, as
 * verified, and signs it with the matching cross-signing key. A flow
 * lives until matrix_client_dismiss_verification, or ten minutes after
 * it ended.
 */
typedef struct matrix_verification matrix_verification;

typedef enum matrix_verification_state {
    MATRIX_VERIFICATION_REQUESTED = 0,
    MATRIX_VERIFICATION_READY = 1,
    MATRIX_VERIFICATION_STARTED = 2,
    MATRIX_VERIFICATION_ACCEPTED = 3,
    MATRIX_VERIFICATION_KEYS_SENT = 4,
    /* The emoji are ready to show. */
    MATRIX_VERIFICATION_KEYS_EXCHANGED = 5,
    MATRIX_VERIFICATION_CONFIRMED = 6,
    MATRIX_VERIFICATION_MAC_VERIFIED = 7,
    MATRIX_VERIFICATION_DONE = 8,
    MATRIX_VERIFICATION_CANCELLED = 9
} matrix_verification_state;

typedef struct matrix_verification_info {
    size_t size;
    matrix_string flow_id;
    matrix_string other_user;
    /* Empty until the other device is known. */
    matrix_string other_device;
    /* Empty for a flow over to-device messages. */
    matrix_string room_id;
    matrix_verification_state state;
    bool we_requested;
    /* Once the keys are exchanged: the seven emoji, their English names,
     * their numbers in the specification's table, and the decimal form. */
    bool has_sas;
    matrix_string emoji[7];
    matrix_string emoji_description[7];
    uint8_t emoji_index[7];
    uint16_t decimals[3];
    /* The code a cancelled flow ended with, such as m.user or m.timeout,
     * and whether this side sent it. */
    matrix_string cancel_code;
    bool is_cancelled_by_us;
} matrix_verification_info;

/* Asks user_id to verify: the device device_id, or every device of the
 * user when it is NULL, over to-device messages; or in room, which is
 * NULL for to-device messages, for another user. */
matrix_status matrix_client_request_verification(matrix_client *client, const char *user_id, const char *device_id, matrix_room *room, matrix_verification **verification);
bool matrix_client_has_verification_changes(const matrix_client *client);
size_t matrix_client_verification_count(matrix_client *client);
/* NULL when index is past the last flow. Flows are oldest first. */
matrix_verification *matrix_client_verification_at(matrix_client *client, size_t index);
matrix_status matrix_verification_get_info(const matrix_verification *verification, matrix_verification_info *info);
matrix_status matrix_client_accept_verification(matrix_client *client, matrix_verification *verification);
matrix_status matrix_client_start_sas(matrix_client *client, matrix_verification *verification);
/* The person saw the same emoji on both devices. */
matrix_status matrix_client_confirm_sas(matrix_client *client, matrix_verification *verification);
/* The person saw different emoji: the flow ends with m.mismatched_sas. */
matrix_status matrix_client_mismatch_sas(matrix_client *client, matrix_verification *verification);
matrix_status matrix_client_cancel_verification(matrix_client *client, matrix_verification *verification);
/* Forgets the flow, which must not be used after. */
void matrix_client_dismiss_verification(matrix_client *client, matrix_verification *verification);

/*
 * Secret storage keeps the private cross-signing keys and the backup key
 * on the server, encrypted with a key that a recovery key, or a
 * passphrase, opens. A verified device of the user also hands them to
 * another on request, as matrix_client_request_secrets asks, which the
 * client does by itself once it verified another device of its user.
 */
/* Makes a new key for secret storage and keeps every secret the client
 * holds under it. recovery_key, in base58 in groups of four, is readable
 * until the next call; show it to the person once. passphrase may be
 * NULL. */
matrix_status matrix_client_enable_secret_storage(matrix_client *client, const char *passphrase, matrix_string *recovery_key);
/* Opens secret storage with a recovery key, or with a passphrase when
 * recovery_key is NULL, and takes the secrets that fit the user's keys.
 * A wrong key fails with MATRIX_ERROR_WRONG_KEY. */
matrix_status matrix_client_open_secret_storage(matrix_client *client, const char *recovery_key, const char *passphrase);
matrix_status matrix_client_request_secrets(matrix_client *client);

/*
 * Key backup keeps the room keys on the server, encrypted to a key that
 * secret storage keeps. The client uploads new room keys after each sync,
 * to a backup that the user's master key or a verified device of the
 * user signed, and to no other.
 */
/* Makes a new backup and uses it from now on. version is readable until
 * the next call. Keep its key with matrix_client_enable_secret_storage
 * after. */
matrix_status matrix_client_enable_backup(matrix_client *client, matrix_string *version);
matrix_status matrix_client_upload_backup(matrix_client *client);
/* Restores the room keys of the server's backup. Events that waited for
 * them decrypt, and the rooms they are in are the changes that
 * matrix_client_change_count and matrix_client_change_at read. A backup
 * the user's keys do not vouch for fails with MATRIX_ERROR_UNTRUSTED. */
matrix_status matrix_client_restore_backup(matrix_client *client);

/* What this device holds of the user's private keys, and whether it adds
 * its room keys to the key backup, which decide what it can do: sign the
 * user's devices and other users, make a new recovery key, and read and
 * add to the backup. */
typedef struct matrix_key_status {
    bool has_master;
    bool has_self_signing;
    bool has_user_signing;
    bool has_backup_key;
    /* The device adds its room keys to a backup that it made, restored
     * from or took the key of, which the user's keys vouch for. */
    bool is_backing_up;
} matrix_key_status;
matrix_status matrix_client_key_status(matrix_client *client, matrix_key_status *status);
/* How many of the room keys the device holds have not gone to the key
 * backup: every one, when it adds to no backup. A device that signs out
 * loses those that no other device holds, so a sign-out warns of them. */
matrix_status matrix_client_count_unbacked_keys(matrix_client *client, uint64_t *count);

#ifdef __cplusplus
}
#endif

#endif

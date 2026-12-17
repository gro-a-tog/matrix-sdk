/*
 * What a room tells of its people, through the C API alone: alice makes a
 * room with power levels of her own and invites bob, whose client names
 * her as the inviter and lists the members; once he joins, he reads each
 * member's level and what the levels allow. Bob asks the server for
 * alice's profile, and for that of a user it does not know, which fails
 * as not found; alice reads her own profile, which her joins carried.
 * Bob's kick of alice is refused, as his level is below the kick level;
 * alice bans carol and lifts the ban, which bob may not, and kicks bob.
 * tests/c/run.sh builds it against the installed header and library and
 * runs it against the fake homeserver.
 *
 *     room_info URL
 */
#include <matrix-sdk.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(matrix_client *client, matrix_status status, const char *what) {
    if (status == MATRIX_OK) return;
    matrix_string error = matrix_client_last_error(client);
    fprintf(stderr, "%s failed with status %d: %.*s\n", what, (int)status, (int)error.len, error.ptr);
    exit(1);
}

static void expect(bool condition, const char *what) {
    if (condition) return;
    fprintf(stderr, "expected %s\n", what);
    exit(1);
}

static bool equals(matrix_string s, const char *text) {
    return s.len == strlen(text) && memcmp(s.ptr, text, s.len) == 0;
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

static int64_t level_of(matrix_client *client, matrix_room *room, const char *user_id) {
    int64_t level = 0;
    check(client, matrix_client_room_power_level(client, room, user_id, &level), "power level");
    return level;
}

static bool allows(matrix_client *client, matrix_room *room, const char *user_id, matrix_action action, const char *argument) {
    bool allowed = false;
    check(client, matrix_client_room_allows(client, room, user_id, action, argument, &allowed), "allows");
    return allowed;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: room_info URL\n");
        return 2;
    }
    matrix_client *alice = start(argv[1], "alice", "wonderland");
    matrix_client *bob = start(argv[1], "bob", "builder");

    const char *invite[] = {"@bob:fake.local"};
    matrix_state_event levels_event = {
        .type = "m.room.power_levels",
        .content = "{\"users\":{\"@alice:fake.local\":100,\"@bob:fake.local\":50},\"users_default\":10,\"invite\":20,\"kick\":60}",
    };
    matrix_create_room_options options = {.size = sizeof options};
    options.name = "Levels in C";
    /* Version 11, whose creator the levels name, as Synapse's default of
       12 would not. */
    options.room_version = "11";
    options.encryption = MATRIX_ROOM_ENCRYPTION_OFF;
    options.invite = invite;
    options.invite_len = 1;
    options.initial_state = &levels_event;
    options.initial_state_len = 1;
    matrix_room *room = NULL;
    check(alice, matrix_client_create_room(alice, &options, &room), "create room");
    matrix_room_info info = {.size = sizeof info};
    check(alice, matrix_room_get_info(room, &info), "room info");
    char room_id[128];
    snprintf(room_id, sizeof room_id, "%.*s", (int)info.id.len, info.id.ptr);

    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_room *invited = matrix_client_get_room(bob, room_id);
    expect(invited != NULL, "bob's sync to bring the invite");
    matrix_string inviter;
    check(bob, matrix_client_room_inviter(bob, invited, &inviter), "inviter");
    printf("bob is invited to %s by %.*s\n", room_id, (int)inviter.len, inviter.ptr);
    expect(equals(inviter, "@alice:fake.local"), "alice as the inviter");
    for (size_t i = 0; i < matrix_room_member_count(invited); i++) {
        matrix_member member = {.size = sizeof member};
        check(bob, matrix_room_member_at(invited, i, &member), "member");
        printf("  member %.*s, membership %d, changed by %.*s\n", (int)member.user_id.len, member.user_id.ptr, (int)member.membership,
            member.sender.len ? (int)member.sender.len : 4, member.sender.len ? member.sender.ptr : "self");
    }
    matrix_member me = {.size = sizeof me};
    check(bob, matrix_room_get_member(invited, "@bob:fake.local", &me), "bob's member");
    expect(me.membership == MATRIX_MEMBERSHIP_INVITE && equals(me.sender, "@alice:fake.local"), "bob's member event to name alice");
    expect(matrix_room_get_member(invited, "@nobody:fake.local", &me) == MATRIX_ERROR_NOT_FOUND, "no member for a stranger");

    matrix_room *joined = NULL;
    check(bob, matrix_client_join(bob, room_id, NULL, 0, NULL, &joined), "join");
    check(bob, matrix_client_sync(bob, 0), "sync");
    expect(matrix_client_room_inviter(bob, joined, &inviter) == MATRIX_ERROR_NOT_FOUND, "no inviter once bob joined");

    matrix_power_levels levels = {.size = sizeof levels};
    check(bob, matrix_client_room_power_levels(bob, joined, &levels), "power levels");
    printf("levels: users_default %" PRId64 ", invite %" PRId64 ", kick %" PRId64 ", ban %" PRId64 ", state_default %" PRId64 ", has_event %d\n",
        levels.users_default, levels.invite, levels.kick, levels.ban, levels.state_default, (int)levels.has_event);
    expect(levels.has_event && levels.users_default == 10 && levels.kick == 60 && levels.ban == 50, "the levels alice set");
    int64_t a = level_of(bob, joined, "@alice:fake.local");
    int64_t b = level_of(bob, joined, "@bob:fake.local");
    int64_t c = level_of(bob, joined, "@carol:fake.local");
    printf("alice %" PRId64 ", bob %" PRId64 ", carol %" PRId64 "\n", a, b, c);
    expect(a == 100 && b == 50 && c == 10, "alice 100, bob 50 and carol users_default");
    expect(allows(bob, joined, "@bob:fake.local", MATRIX_ACTION_INVITE, NULL), "bob to invite");
    expect(!allows(bob, joined, "@bob:fake.local", MATRIX_ACTION_KICK, "@carol:fake.local"), "bob not to kick");
    expect(allows(bob, joined, "@alice:fake.local", MATRIX_ACTION_KICK, "@bob:fake.local"), "alice to kick bob");
    expect(!allows(bob, joined, "@bob:fake.local", MATRIX_ACTION_KICK, "@alice:fake.local"), "bob not to kick alice");
    expect(allows(bob, joined, "@carol:fake.local", MATRIX_ACTION_SEND_MESSAGE, "m.room.message"), "carol to talk");
    expect(!allows(bob, joined, "@carol:fake.local", MATRIX_ACTION_SEND_STATE, "m.room.topic"), "carol not to set the topic");
    bool allowed;
    expect(matrix_client_room_allows(bob, joined, "@bob:fake.local", MATRIX_ACTION_SEND_STATE, NULL, &allowed) == MATRIX_ERROR_INVALID_ARGUMENT,
        "a state event's type to be needed");
    printf("bob may invite, alice may kick him, and carol may talk but not set the topic\n");

    matrix_profile profile = {.size = sizeof profile};
    check(bob, matrix_client_fetch_profile(bob, "@alice:fake.local", &profile), "profile");
    printf("alice's profile: %.*s\n", (int)profile.display_name.len, profile.display_name.ptr);
    expect(equals(profile.display_name, "alice"), "alice's display name");
    expect(matrix_client_fetch_profile(bob, "@nobody:fake.local", &profile) == MATRIX_ERROR_NOT_FOUND, "no profile for a stranger");
    check(alice, matrix_client_get_profile(alice, &profile), "own profile");
    printf("alice's own profile: %.*s\n", (int)profile.display_name.len, profile.display_name.ptr);
    expect(equals(profile.display_name, "alice") && profile.avatar_url.len == 0, "alice's own profile");

    /* The server holds to the levels: bob, below the kick level, may not
       kick alice nor lift a ban. Alice bans carol, who is not in the room,
       lifts the ban, and kicks bob, whose sync then shows him out. */
    expect(matrix_client_kick(bob, joined, "@alice:fake.local", NULL) == MATRIX_ERROR_FORBIDDEN, "bob's kick of alice refused");
    check(alice, matrix_client_ban(alice, room, "@carol:fake.local", "for the test"), "ban");
    check(bob, matrix_client_sync(bob, 0), "sync");
    matrix_member carol = {.size = sizeof carol};
    check(bob, matrix_room_get_member(joined, "@carol:fake.local", &carol), "carol's member");
    expect(carol.membership == MATRIX_MEMBERSHIP_BAN && equals(carol.sender, "@alice:fake.local"), "carol banned by alice");
    expect(matrix_client_unban(bob, joined, "@carol:fake.local", NULL) == MATRIX_ERROR_FORBIDDEN, "bob's unban refused");
    check(alice, matrix_client_unban(alice, room, "@carol:fake.local", NULL), "unban");
    check(alice, matrix_client_kick(alice, room, "@bob:fake.local", "enough"), "kick");
    check(bob, matrix_client_sync(bob, 0), "sync");
    check(bob, matrix_room_get_info(joined, &info), "room info");
    expect(info.membership == MATRIX_MEMBERSHIP_LEAVE, "bob out of the room");
    printf("bob may not kick alice nor unban; alice banned carol, lifted it, and kicked bob\n");

    matrix_client_free(alice);
    matrix_client_free(bob);
    printf("read an inviter, the members, the levels and profiles, and kicked and banned, through the C API\n");
    return 0;
}

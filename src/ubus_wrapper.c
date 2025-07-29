#include "ubus_wrapper.h"
#include "log.h"

#include <libubox/blobmsg_json.h>
#include <libubus.h>
#include <ubusmsg.h>
#include <getopt.h>
#include <arpa/inet.h>

#include "ubus_commands/list_tables.h"
#include "ubus_commands/delete_table.h"

/*
 * Policy for settings
 */
// enum {
// 	SRC,
// 	DST,
// 	SPORT,
// 	DPORT,
// 	RSRC,
// 	RDST,
// 	RSPORT,
// 	RDPORT,
// 	PROTO,
// 	FAMILY,
// 	TIMEOUT,
// 	STATUS,
// 	ZONE,
// 	ORIGZONE,
// 	REPLYZONE,
// 	BUFSIZE,
// 	MASK_SRC,
// 	MASK_DEST,
// 	MASK_SPORT,
// 	MASK_DPORT,
// 	__MAX__SETTINGS
// };

// static const struct blobmsg_policy settings_policy[] = {
// 	[SRC]	     = { .name = "src", .type = BLOBMSG_TYPE_STRING },
// 	[DST]	     = { .name = "dst", .type = BLOBMSG_TYPE_STRING },
// 	[SPORT]	     = { .name = "sport", .type = BLOBMSG_TYPE_INT32 },
// 	[DPORT]	     = { .name = "dport", .type = BLOBMSG_TYPE_INT32 },
// 	[RSRC]	     = { .name = "reply_src", .type = BLOBMSG_TYPE_STRING },
// 	[RDST]	     = { .name = "reply_dst", .type = BLOBMSG_TYPE_STRING },
// 	[RSPORT]     = { .name = "reply_sport", .type = BLOBMSG_TYPE_INT32 },
// 	[RDPORT]     = { .name = "reply_dport", .type = BLOBMSG_TYPE_INT32 },
// 	[PROTO]	     = { .name = "protocol", .type = BLOBMSG_TYPE_STRING },
// 	[FAMILY]     = { .name = "family", .type = BLOBMSG_TYPE_STRING },
// 	[TIMEOUT]    = { .name = "timeout", .type = BLOBMSG_TYPE_INT32 },
// 	[STATUS]     = { .name = "status", .type = BLOBMSG_TYPE_STRING },
// 	[ZONE]	     = { .name = "zone", .type = BLOBMSG_TYPE_STRING },
// 	[ORIGZONE]   = { .name = "orig_zone", .type = BLOBMSG_TYPE_STRING },
// 	[REPLYZONE]  = { .name = "reply_zone", .type = BLOBMSG_TYPE_STRING },
// 	[BUFSIZE]    = { .name = "bufsize", .type = BLOBMSG_TYPE_INT32 },
// 	[MASK_SRC]   = { .name = "mask_src", .type = BLOBMSG_TYPE_STRING },
// 	[MASK_DEST]  = { .name = "mask_dst", .type = BLOBMSG_TYPE_STRING },
// 	[MASK_SPORT] = { .name = "mask_sport", .type = BLOBMSG_TYPE_INT32 },
// 	[MASK_DPORT] = { .name = "mask_dport", .type = BLOBMSG_TYPE_INT32 }
// };

/*
 * This structure is used to define the methods of our ubus object
 */

static const struct ubus_method conntrack_methods[] = {
	UBUS_METHOD("list_table", list_tables_command, list_table_policy),
	UBUS_METHOD("modify_table", modify_table_entry_command, modify_table_policy)
};

/*
 * This structure is used to define the type of our object with methods.
 * */

static struct ubus_object_type conntrack_object_type = UBUS_OBJECT_TYPE("conntrack", conntrack_methods);

/*
 * This structure is used to register our program as an ubus object
 * with our methods and other neccessary data. 
 * */

static struct ubus_object conntrack_object = {
	.name	   = "conntrack",
	.type	   = &conntrack_object_type,
	.methods   = conntrack_methods,
	.n_methods = ARRAY_SIZE(conntrack_methods),
};

int initialise_ubus(struct ubus_context **ctx)
{
	write_log(LOG_INFO, "Initialising uloop...");
	int status = uloop_init();
	if (status != 0) {
		write_log(LOG_CRIT, "Failed to initialize uloop, error code %d", status);
		closelog();
		return status;
	}

	write_log(LOG_INFO, "Connecting to ubus...");
	*ctx = ubus_connect(NULL);
	if (!(*ctx)) {
		write_log(LOG_CRIT, "Failed to connect to ubus.");
		uloop_done();
		closelog();
		return -1;
	}

	ubus_add_uloop(*ctx);
	status = ubus_add_object(*ctx, &conntrack_object);

	if (status != 0) {
		write_log(LOG_CRIT, "Failed to initialize add esp object: %s", ubus_strerror(status));
		write_log(LOG_CRIT, "argument: %x %x", *ctx, &conntrack_object);
		ubus_free(*ctx);
		uloop_done();
		closelog();
		return -2;
	}
	return 0;
}

void run_ubus()
{
	uloop_run();
}

void cleanup_ubus(struct ubus_context *ctx)
{
	ubus_free(ctx);
	uloop_done();
}

void stop_ubus()
{
	uloop_end();
}

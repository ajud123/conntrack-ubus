#include <stdlib.h>
#include <syslog.h>
#include <time.h>
#include <signal.h>
#include <libubus.h>
#include "utils.h"
#include "ubus_wrapper.h"
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

#include "conntrack.h"
#include <libxml2/libxml/parser.h>

static int state = 1;

void handle_exit(int signum)
{
        state = 0xFF;
        syslog(LOG_INFO, "Received signal %d, setting state to %d", signum, state);
        stop_ubus();
        xmlCleanupParser();
}

int main(int argc, char **argv)
{
        (void) argc;
        (void) argv;
        signal(SIGINT, handle_exit);
        signal(SIGTERM, handle_exit);
        signal(SIGQUIT, handle_exit);
        signal(SIGABRT, handle_exit);
        xmlInitParser();

        openlog(NULL, LOG_PID | LOG_NDELAY, LOG_DAEMON);
        
        struct ubus_context *ctx;

        if(ctx == NULL) {
                syslog(LOG_ERR, "Failed to connect to ubus");
        }

        initialise_ubus(&ctx);

        run_ubus();

        syslog(LOG_INFO, "Stopping conntrack ubus interface...");
        ubus_free(ctx);

        xmlCleanupParser();
	closelog();
        return state;
}
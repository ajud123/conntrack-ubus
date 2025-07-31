BIN:=conntrack-ubus
LDLIBS:= \
	-ljson-c \
	-lblobmsg_json \
	-lubox \
	-lubus \
	-luci \
	-lnetfilter_conntrack \
	-lmnl \
	-lxml2

LDFLAGS:= -L./ubus_commands/
CPPFLAGS:= -I$(CURDIR) -I$(CURDIR)/ubus_commands  -Wall -Wextra -Werror

ifdef DESKTOP_BUILD
	CPPFLAGS += -g 
else

endif

# SRC:= $(wildcard *.c)
SRC:= $(shell find ./ -name "*.c")
OBJS:= $(SRC:.c=.o)

.PHONY:= all clean

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CPPFLAGS) -o $@ $^ $(LDLIBS)

clean:
	rm -f $(BIN)
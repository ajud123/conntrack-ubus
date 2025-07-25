BIN:=conntrack-ubus
LDFLAGS:= \
	-lblobmsg_json \
	-lubox \
	-lubus \
	-luci \
	-lnetfilter_conntrack \
	-lmnl
CPPFLAGS:= -I$(CURDIR) -Wall -Wextra -Werror

ifdef DESKTOP_BUILD
	CPPFLAGS += -g 
else
	LDFLAGS += -largp 

endif

SRC:= $(wildcard *.c)
OBJS:= $(SRC:.c=.o)

.PHONY:= all clean

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CPPFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(BIN)
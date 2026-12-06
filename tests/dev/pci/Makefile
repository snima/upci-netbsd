CC?=	cc
CFLAGS?= -O2 -Wall -Wextra -Werror
CPPFLAGS+= -I../../..

PROG=	t_upci_edu

all: $(PROG)

$(PROG): t_upci_edu.c ../../../include/dev/pci/upci_io.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ t_upci_edu.c

clean:
	rm -f $(PROG)

.PHONY: all clean

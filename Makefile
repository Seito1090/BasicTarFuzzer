CC ?= gcc
CPPFLAGS ?= -D_POSIX_C_SOURCE=200809L
CFLAGS ?= -std=c99 -Wall -Wextra -O2 -g
.DEFAULT_GOAL := all

SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)
TARGET := fuzzer

.PHONY: all clean FORCE

FORCE:

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OBJ) -o $(TARGET)

src/%.o: src/%.c FORCE
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET) $(OBJ)

# Python + Flask makefile

VENV = .venv
VENV_PYTHON3 = $(VENV)/bin/python3

ADMIN ?= test:testpass
PROGRAM ?= ../client

CC = gcc
CFLAGS = -Wall -Werror -Wextra

all: venv deps client

client: client.c parson.c requests.c helpers.c buffer.c 
	$(CC) $(CFLAGS) client.c parson.c requests.c helpers.c buffer.c -lm -o client

venv: $(VENV_PYTHON3)
$(VENV_PYTHON3):
	python3 -m venv "$(VENV)"

deps: venv
	$(VENV_PYTHON3) -m pip install -r requirements.txt

A ?= --debug --admin "$(ADMIN)"
run:
	$(VENV_PYTHON3) checker.py $(PROGRAM) $(A)

clean:
	rm -rf client
UUID := authora@niravpatel15
DEST := $(HOME)/.local/share/gnome-shell/extensions/$(UUID)

.PHONY: test test-gjs test-wayland install uninstall zip check

test:
	cd helper && python3 -m unittest

test-wayland:
	extension/tests/wayland_smoke.sh

test-gjs:
	gjs extension/tests/client_test.js

check:
	@for f in $$(find extension -name '*.js' ! -path '*/vendor/*'); do node --check $$f || exit 1; done; echo "js syntax ok"

install:
	mkdir -p $(DEST)
	rsync -a --delete --exclude tests --exclude __pycache__ extension/ $(DEST)/
	rsync -a --exclude tests --exclude __pycache__ helper/ $(DEST)/helper/
	glib-compile-schemas --strict $(DEST)/schemas
	@echo "Installed to $(DEST)."
	@echo "Load it: on X11 press Alt+F2, type r, Enter; on Wayland log out and back in."
	@echo "Then (first time only): gnome-extensions enable $(UUID)"

uninstall:
	rm -rf $(DEST)

zip:
	rm -rf build && mkdir -p build/pkg
	rsync -a extension/ build/pkg/
	rsync -a --exclude tests --exclude __pycache__ helper/ build/pkg/helper/
	glib-compile-schemas --strict build/pkg/schemas
	rm -rf build/pkg/tests
	chmod -R go-w build/pkg
	cd build/pkg && zip -qr ../$(UUID).zip .
	@echo build/$(UUID).zip

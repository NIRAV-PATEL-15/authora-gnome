UUID := authora@niravpatel15
DEST := $(HOME)/.local/share/gnome-shell/extensions/$(UUID)

.PHONY: test install uninstall zip check

test:
	cd helper && python3 -m unittest

test-gjs:
	gjs extension/tests/client_test.js

check:
	@for f in $$(find extension -name '*.js' ! -path '*/vendor/*'); do node --check $$f || exit 1; done; echo "js syntax ok"

install:
	mkdir -p $(DEST)
	rsync -a --delete --exclude tests --exclude __pycache__ extension/ $(DEST)/
	rsync -a --exclude tests --exclude __pycache__ helper/ $(DEST)/helper/
	@echo "Installed to $(DEST). Restart GNOME Shell (Alt+F2, r, Enter), then: gnome-extensions enable $(UUID)"

uninstall:
	rm -rf $(DEST)

zip:
	rm -rf build && mkdir -p build/pkg
	rsync -a extension/ build/pkg/
	rsync -a --exclude tests --exclude __pycache__ helper/ build/pkg/helper/
	rm -rf build/pkg/tests
	chmod -R go-w build/pkg
	cd build/pkg && zip -qr ../$(UUID).zip .
	@echo build/$(UUID).zip

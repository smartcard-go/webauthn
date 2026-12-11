GO ?= go

.PHONY: test test-race vet check clean

test:
	$(GO) test -count=1 ./...

test-race:
	$(GO) test -race -count=1 -v ./...

vet:
	$(GO) vet ./...

check: vet test-race
	GOOS=darwin GOARCH=arm64 $(GO) build ./...

clean:
	rm -f *.test *.out coverage.txt

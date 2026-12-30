# The commands the checks call. Only the Emergency Stop Holder and Deputy change
# this file, in an upkeep pull request.
#
#   make build    build the httpsig binary offline from a clean checkout
#   make cases    run every case and print the results
#   make smoke    run only the C01 smoke cases
#   make lint     run gofmt, go vet, and the text layout checker
#   make check    run the five checks locally, for the issue you name:
#                 make check ISSUE=12

.PHONY: build cases smoke lint test check

build:
	CGO_ENABLED=0 GOPROXY=off go build -trimpath -o ./httpsig ./cmd/httpsig

cases: build
	python3 harness/run.py

smoke: build
	python3 harness/run.py --only C01/

test:
	GOPROXY=off go test -v -count=1 ./...

lint:
	test -z "$$(gofmt -l .)"
	GOPROXY=off go vet ./...
	python3 tools/format_check.py

check:
	python3 tools/checks.py all $(if $(ISSUE),--issue $(ISSUE)) $(if $(UPKEEP),--upkeep) $(if $(REVERTS),--reverts $(REVERTS))

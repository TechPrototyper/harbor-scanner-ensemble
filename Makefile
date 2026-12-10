.PHONY: test vet build lint-chart docker

test: ## run the Go test suite
	go test ./...

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -o bin/ensemble ./cmd/ensemble

lint-chart:
	helm lint charts/harbor-scanner-ensemble

docker:
	docker build -t harbor-scanner-ensemble:dev .

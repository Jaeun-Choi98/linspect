LDFLAGS := -s -w
export CGO_ENABLED := 0

.PHONY: build test clean

build:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/linspect-amd64 ./cmd/linspect
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/linspect-arm64 ./cmd/linspect
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/linspect.exe ./cmd/linspect
	go build -trimpath -ldflags "$(LDFLAGS)" -o dist/linspect ./cmd/linspect
	cp example.env.ini dist/

test:
	go vet ./...
	GOOS=linux go vet ./...
	GOOS=windows go vet ./...
	go test ./...

clean:
	rm -rf dist

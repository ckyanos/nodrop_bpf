.PHONY: build test clean

build:
	go build -buildmode=c-shared -o libnodrop_bpf.so .

test:
	go test ./...

clean:
	rm -f libnodrop_bpf.so libnodrop_bpf.h

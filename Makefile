GO ?= $(shell which go)
OS ?= $(shell $(GO) env GOOS)
ARCH ?= $(shell $(GO) env GOARCH)

IMAGE_NAME := "cert-manager-webhook-porkbun"
IMAGE_TAG := "latest"

OUT := $(shell pwd)/_out

# Kubernetes version of the envtest control plane binaries used by `make test`.
KUBE_VERSION ?= 1.36.2

# setup-envtest is versioned alongside controller-runtime.
ENVTEST_VERSION := $(shell $(GO) list -m -f '{{ .Version }}' sigs.k8s.io/controller-runtime)
ENVTEST := $(CURDIR)/_test/bin/setup-envtest
ENVTEST_ASSETS := $(CURDIR)/_test/k8s/$(KUBE_VERSION)-$(OS)-$(ARCH)

.PHONY: test
test: $(ENVTEST)
	$(ENVTEST) use $(KUBE_VERSION) --bin-dir $(CURDIR)/_test >/dev/null
	TEST_ASSET_ETCD="$(ENVTEST_ASSETS)/etcd" \
	TEST_ASSET_KUBE_APISERVER="$(ENVTEST_ASSETS)/kube-apiserver" \
	TEST_ASSET_KUBECTL="$(ENVTEST_ASSETS)/kubectl" \
	$(GO) test -v .

$(ENVTEST):
	mkdir -p $(dir $(ENVTEST))
	GOBIN=$(dir $(ENVTEST)) $(GO) install sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION)

.PHONY: clean
clean:
	rm -rf _test $(OUT)

.PHONY: build
build:
	docker build -t "$(IMAGE_NAME):$(IMAGE_TAG)" .

.PHONY: rendered-manifest.yaml
rendered-manifest.yaml:
	mkdir -p "$(OUT)"
	helm template \
	    porkbun-webhook \
        --set image.repository=$(IMAGE_NAME) \
        --set image.tag=$(IMAGE_TAG) \
        deploy/porkbun-webhook > "$(OUT)/rendered-manifest.yaml"
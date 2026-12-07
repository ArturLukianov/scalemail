LAB := ./lab/dc

.PHONY: vps-images vps-bundle proto test lint lab-up lab-down lab-reset lab-logs lab-smoke lab-scenarios lab-attacks lab-attacks-static lab-aitm

proto: ## regenerate Go code from proto/ (needs buf, protoc-gen-go, protoc-gen-go-grpc)
	buf lint
	buf generate

test:
	go vet ./...
	go test ./...

lab-up: ## build and start the local lab
	$(LAB) up -d --build --wait

lab-down:
	$(LAB) --profile "*" down --remove-orphans

lab-reset: ## stop the lab and delete its mail, keys and database
	$(LAB) --profile "*" down -v --remove-orphans

lab-logs:
	$(LAB) logs -f --tail=50

lab-smoke: ## send test mail through the lab and check the results
	./lab/smoke.sh

lab-scenarios: ## run the attack and failure scenarios against the lab (needs jq)
	./lab/scenarios/run.sh

lab-attacks: ## send the modern-attack samples through the lab and print the matrix (needs jq; LANGS=ru,zh for the multilingual set)
	./lab/attacks/run.sh $(if $(LANGS),--langs $(LANGS))

lab-attacks-static: ## the per-language static report of the attack samples, no lab (LANGS=ru,zh to limit)
	./lab/attacks/run.sh --static $(if $(LANGS),--langs $(LANGS))

lab-aitm: ## measure the gateway against AiTM phishing under four configs (needs jq; --llm local for config D)
	./lab/aitm/run.sh

# --- VPS deployment kit (deploy/vps/README.md) ----------------------------------
VPS_VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
VPS_PROXY_IMAGE ?= nginxinc/nginx-unprivileged:1.29-alpine
VPS_BUNDLE := dist/scalemail-vps-$(VPS_VERSION)

vps-images: ## build the production images tagged $(VPS_VERSION)
	docker build -t scalemail/gateway:$(VPS_VERSION) -f deploy/gateway/Dockerfile .
	docker build -t scalemail/plugin-llm:$(VPS_VERSION) -f deploy/plugin-llm/Dockerfile .
	docker build -t scalemail/plugin-pagecheck:$(VPS_VERSION) -f deploy/plugin-pagecheck/Dockerfile .
	docker build -t scalemail/postfix:$(VPS_VERSION) deploy/postfix
	docker build -t scalemail/dovecot:$(VPS_VERSION) deploy/dovecot

vps-bundle: vps-images ## kit plus saved images in dist/, to copy to the VPS
	rm -rf $(VPS_BUNDLE) && mkdir -p $(VPS_BUNDLE)/images
	tar -C deploy/vps --exclude=./test -cf - . | tar -C $(VPS_BUNDLE) -xf -
	echo $(VPS_VERSION) > $(VPS_BUNDLE)/VERSION
	docker image inspect $(VPS_PROXY_IMAGE) >/dev/null 2>&1 || docker pull $(VPS_PROXY_IMAGE)
	docker save -o $(VPS_BUNDLE)/images/scalemail.tar \
	  scalemail/gateway:$(VPS_VERSION) scalemail/plugin-llm:$(VPS_VERSION) \
	  scalemail/plugin-pagecheck:$(VPS_VERSION) scalemail/postfix:$(VPS_VERSION) \
	  scalemail/dovecot:$(VPS_VERSION) $(VPS_PROXY_IMAGE)
	tar -C dist -czf $(VPS_BUNDLE).tar.gz scalemail-vps-$(VPS_VERSION)
	@echo "bundle: $(VPS_BUNDLE).tar.gz (copy it to the VPS, unpack, sudo ./install.sh)"

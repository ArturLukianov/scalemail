LAB := ./lab/dc

.PHONY: proto test lint lab-up lab-down lab-reset lab-logs lab-smoke lab-scenarios lab-attacks lab-attacks-static lab-aitm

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

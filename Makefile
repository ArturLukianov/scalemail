LAB := ./lab/dc

.PHONY: proto test lint lab-up lab-down lab-reset lab-logs lab-smoke lab-scenarios lab-attacks

proto: ## regenerate Go code from proto/ (needs buf, protoc-gen-go, protoc-gen-go-grpc)
	buf lint
	buf generate

test:
	go vet ./...
	go test ./...

lab-up: ## build and start the local lab
	$(LAB) up -d --build --wait

lab-down:
	$(LAB) down

lab-reset: ## stop the lab and delete its mail, keys and database
	$(LAB) down -v

lab-logs:
	$(LAB) logs -f --tail=50

lab-smoke: ## send test mail through the lab and check the results
	./lab/smoke.sh

lab-scenarios: ## run the attack and failure scenarios against the lab (needs jq)
	./lab/scenarios/run.sh

lab-attacks: ## send the modern-attack samples through the lab and print the matrix (needs jq)
	./lab/attacks/run.sh

TAMARIN ?= tamarin-prover
DERIVCHECK_TIMEOUT ?= 60
MODEL := distributed_convergence_v0.spthy

.PHONY: prove prove-lemmas prove-controls interactive

prove: prove-lemmas prove-controls

prove-lemmas:
	@python3 -B prove_tamarin.py -- $(TAMARIN) $(MODEL) --prove --quit-on-warning \
		--derivcheck-timeout=$(DERIVCHECK_TIMEOUT)

prove-controls:
	@python3 -B verify_convergence.py -- $(TAMARIN)

interactive:
	$(TAMARIN) interactive $(MODEL) --quit-on-warning

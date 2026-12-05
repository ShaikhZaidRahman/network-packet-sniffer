.PHONY: test run demo clean
PY ?= python3

test:
	$(PY) -m unittest discover -s tests -t . -v

run:
	sudo $(PY) packet_sniffer.py

# Capture on loopback while generating local traffic; writes sample_logs/
demo:
	( sleep 2; $(PY) scripts/generate_traffic.py ) & \
	sudo $(PY) packet_sniffer.py -i lo -d 7 -x 32 --stats-interval 4 -q \
	  -l sample_logs/sample_network.log --stats-json sample_logs/sample_stats.json; wait

clean:
	rm -rf logs __pycache__ */__pycache__ *.egg-info build dist

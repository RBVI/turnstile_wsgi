PYTHON = python3
PACKAGE = turnstile_wsgi

WHEEL = ${PACKAGE}-*-py3-none-any.whl

wheel dist/${WHEEL}:
	${PYTHON} -m build

install: dist/${WHEEL}
	${PYTHON} -m pip install dist/${WHEEL}

prereqs:
	# install Python packages need to build this package
	${PYTHON} -m pip install build

clean:
	rm -rf src/${PACKAGE}.egg-info src/__pycache__ dist .mypy_cache .ruff_cache

demo-src:
	# run demo server from source directory
	${PYTHON} -m src demo-html

demo-installed:
	# run demo server from installed location
	${PYTHON} -m turnstile_wsgi demo-html


# Different lint programs catch different things.
# Give options to ignore long lines, various
# deliberate choices, and false postives.

flake8:
	# check for conformance with PEP 8
	${PYTHON} -m flake8 --ignore E501,W503 src

pylint:
	# use pylint linter
	${PYTHON} -m pylint --disable C0301 src

ruff:
	# use ruff linter
	ruff check --select ALL --ignore E501,T201,I001,D203,D213,S105,C901 src

mypy:
	# run type checking
	${PYTHON} -m mypy --follow-untyped-imports src

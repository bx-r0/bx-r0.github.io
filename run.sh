#!/bin/sh

exec ruby -rrubygems -e 'load Gem.activate_bin_path("bundler", "bundle", ">= 0.a")' -- exec jekyll serve "$@"

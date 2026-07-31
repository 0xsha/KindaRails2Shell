# syntax=docker/dockerfile:1

# Digest-pinned official Ruby image used for both vulnerable and patched labs.
ARG RUBY_IMAGE=docker.io/library/ruby:3.4.10-slim@sha256:614edae6a80eb2a7cf1984f03a6d814f523a48355e8f96deb5ddd25faa86353e

FROM ${RUBY_IMAGE} AS base

ENV DEBIAN_FRONTEND=noninteractive \
    BUNDLE_PATH=/usr/local/bundle \
    RAILS_ENV=development

RUN apt-get update \
 && apt-get install -y --no-install-recommends libvips42 sqlite3 \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

FROM base AS build

ARG RAILS_VERSION=8.1.3

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential git libsqlite3-dev libssl-dev pkg-config \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*

RUN gem install rails -v "${RAILS_VERSION}" --no-document

WORKDIR /srv
RUN rails "_${RAILS_VERSION}_" new app \
      --database=sqlite3 \
      --skip-test --skip-system-test --skip-jbuilder \
      --skip-action-mailbox --skip-action-text --skip-hotwire \
      --skip-git --skip-docker --skip-rubocop --skip-brakeman

WORKDIR /srv/app

# Prevent Bundler from silently selecting a newer patched Rails release.
RUN sed -i -E "s/^gem \"rails\".*/gem \"rails\", \"=${RAILS_VERSION}\"/" Gemfile \
 && bundle install \
 && bundle add image_processing --version "~> 1.2"

COPY overlay/ /srv/app/

RUN chmod 0755 bin/lab-entrypoint \
 && bin/rails active_storage:install \
 && bin/rails db:migrate \
 && bin/rails runner 'require "ruby-vips"; puts "boot check: rails=#{Rails::VERSION::STRING} ruby-vips=#{Vips::VERSION} libvips=#{Vips.version(0)}.#{Vips.version(1)}.#{Vips.version(2)}"'

FROM base

RUN groupadd --system --gid 1000 rails \
 && useradd --system --uid 1000 --gid 1000 --create-home rails

WORKDIR /srv/app
COPY --chown=rails:rails --from=build /usr/local/bundle /usr/local/bundle
COPY --chown=rails:rails --from=build /srv/app /srv/app

USER 1000:1000

EXPOSE 3000
ENTRYPOINT ["bin/lab-entrypoint"]
CMD ["bin/rails", "server", "-b", "0.0.0.0", "-p", "3000"]

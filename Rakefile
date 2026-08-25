# frozen_string_literal: true

require "bundler/gem_tasks"
require "rake/extensiontask"
require "rspec/core/rake_task"

Rake::ExtensionTask.new("seccomp_ext")

RSpec::Core::RakeTask.new(:spec) do |task|
  task.pattern = "spec/{unit,live}/**/*_spec.rb"
end

RSpec::Core::RakeTask.new("spec:unit") do |task|
  task.pattern = "spec/unit/**/*_spec.rb"
end

RSpec::Core::RakeTask.new("spec:live") do |task|
  task.pattern = "spec/live/**/*_spec.rb"
end

require "rubocop/rake_task"
RuboCop::RakeTask.new

desc "Validate RBS signatures"
task :rbs do
  sh "bundle exec rbs validate"
end

desc "Report API documentation coverage"
task :yard do
  sh "bundle exec yard stats --list-undoc"
end

task default: %i[compile spec rubocop]

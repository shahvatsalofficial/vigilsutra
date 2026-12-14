class Vigilsutra < Formula
  desc "Offline read-only security auditor"
  homepage "https://github.com/shahvatsalofficial/vigilsutra"
  url "https://registry.npmjs.org/vigilsutra/-/vigilsutra-0.23.0.tgz"
  version "0.23.0"
  license "Apache-2.0"

  depends_on "node"

  def install
    system "npm", "install", "-g", "--prefix", prefix, "vigilsutra@0.23.0"
  end
end

class Arremon < Formula
  desc "Compact C11 web server and reverse proxy for modern protocols"
  homepage "https://github.com/Sean-Khorasani/Arremon"
  url "https://github.com/Sean-Khorasani/Arremon/archive/refs/tags/v0.8.1.tar.gz"
  sha256 "c18b37e98c99c0e4c840b054b3788cb0c4454230aaa7fa3d36e61118ca075a17"
  license "Apache-2.0"
  head "https://github.com/Sean-Khorasani/Arremon.git", branch: "main"

  depends_on :linux

  def install
    system "make", "-j#{ENV.make_jobs}"
    bin.install "arremon"
    etc.install "arremon.conf" => "arremon/arremon.conf"
    man8.install "man/arremon.8"
    doc.install "README.md", "CHANGELOG.md", "LICENSE", "NOTICE"
    pkgshare.install "docs"
  end

  def caveats
    <<~EOS
      The default configuration is installed at:
        #{etc}/arremon/arremon.conf
      Copy it to a writable location or edit the paths before running the
      service. This core-only formula does not build optional modules; build
      them from the source archive with `make modules` when needed.
    EOS
  end

  test do
    assert_match "arremon 0.8.1", shell_output("#{bin}/arremon --version")
    assert_path_exists man8/"arremon.8"
  end
end

{ lib
, stdenv
, src
}:

stdenv.mkDerivation rec {
  pname = "arremon";
  version = "0.8.1";
  inherit src;

  # Core-only static mbedTLS build (vendored, no runtime library dependency).
  # Build optional modules by extending buildInputs with openssl/pcre2 and
  # running `make modules`; see docs/MODULES.md.
  dontConfigure = true;
  buildPhase = ''
    runHook preBuild
    make -j$NIX_BUILD_CORES
    runHook postBuild
  '';
  installPhase = ''
    runHook preInstall
    install -Dm755 arremon "$out/bin/arremon"
    install -Dm644 arremon.conf "$out/etc/arremon/arremon.conf"
    install -Dm644 man/arremon.8 "$out/share/man/man8/arremon.8"
    install -Dm644 LICENSE "$out/share/doc/arremon/LICENSE"
    install -Dm644 NOTICE "$out/share/doc/arremon/NOTICE"
    install -Dm644 README.md CHANGELOG.md "$out/share/doc/arremon/"
    install -d "$out/share/doc/arremon/docs"
    install -m644 docs/*.md "$out/share/doc/arremon/docs/"
    runHook postInstall
  '';

  meta = with lib; {
    description = "Compact C11 web server and reverse proxy for modern protocols";
    homepage = "https://github.com/Sean-Khorasani/Arremon";
    license = licenses.asl20;
    platforms = platforms.linux;
    maintainers = [ ];
    mainProgram = "arremon";
  };
}

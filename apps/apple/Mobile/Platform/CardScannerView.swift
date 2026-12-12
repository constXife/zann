import AVFoundation
import OSLog
import SwiftUI
import Vision
import ZannCoreKit

private let scannerLog = Logger(subsystem: "com.rlyeh.zann", category: "card-scanner")

/// On-device payment card scanner for iOS and iPadOS.
///
/// Video frames are processed strictly in memory via Apple Vision and discarded
/// immediately; nothing is written to disk or Photos. Recognized lines are
/// parsed by `zann-ui-core` (`parseScannedCard`) and returned to the open draft
/// for manual review before saving.
struct CardScannerView: View {
    let strings: Strings
    let onScanned: (ScannedCardFfi) -> Void
    let onCancel: () -> Void

    @State private var authorization = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var cameraAvailable = AVCaptureDevice.default(for: .video) != nil

    var body: some View {
        NavigationStack {
            ZStack {
                Color.black.ignoresSafeArea()
                if !cameraAvailable {
                    statusMessage(strings("scanner.cameraUnavailable"), systemImage: "camera.fill")
                } else if authorization == .authorized {
                    CameraPreviewRepresentable(onScanned: onScanned)
                        .ignoresSafeArea()
                    guideOverlay
                } else if authorization == .denied || authorization == .restricted {
                    statusMessage(strings("scanner.permissionDenied"), systemImage: "lock.fill")
                } else {
                    ProgressView()
                        .tint(.white)
                        .task {
                            let granted = await AVCaptureDevice.requestAccess(for: .video)
                            authorization = granted ? .authorized : .denied
                        }
                }
            }
            .navigationTitle(strings("scanner.title"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(strings("common.cancel"), action: onCancel)
                }
            }
        }
    }

    private var guideOverlay: some View {
        VStack(spacing: 16) {
            Spacer()
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(Color.white.opacity(0.9), lineWidth: 2)
                .aspectRatio(1.586, contentMode: .fit)
                .frame(maxWidth: 420)
                .padding(.horizontal, 24)
            Text(strings("scanner.hint"))
                .font(.callout)
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
                .padding(.vertical, 8)
                .background(.black.opacity(0.55), in: Capsule())
            Spacer()
        }
        .allowsHitTesting(false)
    }

    private func statusMessage(_ message: String, systemImage: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: systemImage)
                .font(.largeTitle)
                .foregroundStyle(.secondary)
            Text(message)
                .foregroundStyle(.white)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
        }
    }
}

private struct CameraPreviewRepresentable: UIViewControllerRepresentable {
    let onScanned: (ScannedCardFfi) -> Void

    func makeUIViewController(context: Context) -> CardScannerController {
        CardScannerController(onScanned: onScanned)
    }

    func updateUIViewController(_ uiViewController: CardScannerController, context: Context) {}
}

private final class CardScannerController: UIViewController, AVCaptureVideoDataOutputSampleBufferDelegate {
    private let onScanned: (ScannedCardFfi) -> Void
    private let session = AVCaptureSession()
    private let processingQueue = DispatchQueue(label: "com.rlyeh.zann.card-scanner", qos: .userInitiated)
    private var previewLayer: AVCaptureVideoPreviewLayer?
    private let videoOutput = AVCaptureVideoDataOutput()
    private var geometryObservation: NSKeyValueObservation?

    private var lastProcessedAt: CFAbsoluteTime = 0
    private var completed = false
    private var framesWithNumber = 0
    private var accumulated = ScannedCardFfi(number: nil, expiry: nil, cardholder: nil, cvv: nil)

    init(onScanned: @escaping (ScannedCardFfi) -> Void) {
        self.onScanned = onScanned
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { nil }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        configureSession()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        previewLayer?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        processingQueue.async { [weak self] in
            guard let self, !self.completed, !self.session.isRunning else { return }
            self.session.startRunning()
        }
    }

    override func viewIsAppearing(_ animated: Bool) {
        super.viewIsAppearing(animated)
        geometryObservation = view.window?.windowScene?.observe(
            \.effectiveGeometry,
            options: [.initial, .new]
        ) { [weak self] scene, _ in
            self?.updateVideoOrientation(scene.effectiveGeometry.interfaceOrientation)
        }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        geometryObservation = nil
        stopSession()
    }

    deinit {
        stopSession()
    }

    private func configureSession() {
        session.beginConfiguration()
        session.sessionPreset = .high

        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else {
            session.commitConfiguration()
            return
        }
        session.addInput(input)
        focusOnNearbyCard(device)

        videoOutput.alwaysDiscardsLateVideoFrames = true
        videoOutput.setSampleBufferDelegate(self, queue: processingQueue)
        if session.canAddOutput(videoOutput) {
            session.addOutput(videoOutput)
        }
        session.commitConfiguration()

        let preview = AVCaptureVideoPreviewLayer(session: session)
        preview.videoGravity = .resizeAspectFill
        preview.frame = view.bounds
        view.layer.addSublayer(preview)
        previewLayer = preview
    }

    /// A card fills the guide only at close range, so do not hunt through the background.
    private func focusOnNearbyCard(_ device: AVCaptureDevice) {
        guard device.isAutoFocusRangeRestrictionSupported else { return }
        do {
            try device.lockForConfiguration()
            device.autoFocusRangeRestriction = .near
            device.unlockForConfiguration()
        } catch {
            // Another app may hold the camera configuration; default focus still scans.
            scannerLog.error("Card scanner focus setup failed: \(String(describing: error), privacy: .public)")
        }
    }

    /// One orientation drives both connections, so Vision always reads text the
    /// way the preview shows it. Scene geometry also reports 180-degree turns,
    /// which change no bounds and therefore trigger no layout pass.
    private func updateVideoOrientation(_ interfaceOrientation: UIInterfaceOrientation) {
        // Both enums share raw values; only `unknown` has no video counterpart.
        guard let orientation = AVCaptureVideoOrientation(rawValue: interfaceOrientation.rawValue) else { return }
        for connection in [previewLayer?.connection, videoOutput.connection(with: .video)].compactMap({ $0 })
        where connection.isVideoOrientationSupported {
            connection.videoOrientation = orientation
        }
    }

    private func stopSession() {
        processingQueue.async { [session] in
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        if completed { return }
        let now = CFAbsoluteTimeGetCurrent()
        if now - lastProcessedAt < 0.25 { return }
        lastProcessedAt = now

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }

        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false

        let handler = VNImageRequestHandler(cvPixelBuffer: pixelBuffer, orientation: .up, options: [:])
        guard (try? handler.perform([request])) != nil,
              let observations = request.results else { return }

        let lines = observations.compactMap { $0.topCandidates(1).first?.string }
        guard !lines.isEmpty else { return }

        let parsed = parseScannedCard(lines: lines)
        if parsed.number != nil { framesWithNumber += 1 }
        accumulated = ScannedCardFfi(
            number: accumulated.number ?? parsed.number,
            expiry: accumulated.expiry ?? parsed.expiry,
            cardholder: accumulated.cardholder ?? parsed.cardholder,
            cvv: accumulated.cvv ?? parsed.cvv
        )

        // Deliver as soon as we have both number and expiry, or after 3 frames with a Luhn-valid number.
        guard accumulated.number != nil,
              accumulated.expiry != nil || framesWithNumber >= 3 else { return }

        completed = true
        let result = accumulated
        accumulated = ScannedCardFfi(number: nil, expiry: nil, cardholder: nil, cvv: nil)
        if session.isRunning {
            session.stopRunning()
        }
        DispatchQueue.main.async { [weak self] in
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            self?.onScanned(result)
        }
    }
}

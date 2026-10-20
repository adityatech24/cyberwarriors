/**
 * EvidenceShield AI — Upload Page
 */
(function () {
  'use strict';

  const dropZone   = document.getElementById('dropZone');
  const fileInput  = document.getElementById('fileInput');
  const filePreview = document.getElementById('filePreview');
  const fileName   = document.getElementById('fileName');
  const fileType   = document.getElementById('fileType');
  const fileSize   = document.getElementById('fileSize');
  const fileIcon   = document.getElementById('fileIcon');
  const clearBtn   = document.getElementById('clearFile');
  const submitBtn  = document.getElementById('submitBtn');
  const uploadForm = document.getElementById('uploadForm');
  const hiddenInput = document.getElementById('hiddenFileInput');
  const progressEl = document.getElementById('uploadProgress');

  let selectedFile = null;

  const IMAGE_EXTS = ['jpg','jpeg','png','tiff','tif','webp'];
  const AUDIO_EXTS = ['wav','mp3','flac','m4a','aac','ogg'];
  const VIDEO_EXTS = ['mp4','avi','mov','mkv','webm'];

  function getIconClass(name) {
    const ext = name.split('.').pop().toLowerCase();
    if (IMAGE_EXTS.includes(ext)) return 'bi-image-fill';
    if (AUDIO_EXTS.includes(ext)) return 'bi-music-note-beamed';
    if (VIDEO_EXTS.includes(ext)) return 'bi-camera-video-fill';
    return 'bi-file-earmark-fill';
  }

  function humanSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1024 / 1024).toFixed(2) + ' MB';
  }

  function getMediaType(name) {
    const ext = name.split('.').pop().toLowerCase();
    if (IMAGE_EXTS.includes(ext)) return 'Image';
    if (AUDIO_EXTS.includes(ext)) return 'Audio';
    if (VIDEO_EXTS.includes(ext)) return 'Video';
    return 'Unknown';
  }

  function showFile(file) {
    selectedFile = file;
    fileName.textContent = file.name;
    fileType.textContent = getMediaType(file.name);
    fileSize.textContent = humanSize(file.size);
    fileIcon.className = 'bi ' + getIconClass(file.name) + ' fs-3 text-cyan';
    filePreview.classList.remove('d-none');
    submitBtn.disabled = false;

    // Transfer to the real form file input via DataTransfer
    const dt = new DataTransfer();
    dt.items.add(file);
    hiddenInput.files = dt.files;
    // Update form to use the hidden input by copying to actual file input
    const realInput = uploadForm.querySelector('input[name="file"]');
    if (realInput && realInput !== hiddenInput) {
      realInput.files = dt.files;
    }
  }

  function clearFile() {
    selectedFile = null;
    filePreview.classList.add('d-none');
    submitBtn.disabled = true;
    fileInput.value = '';
  }

  // Drag & Drop
  if (dropZone) {
    dropZone.addEventListener('dragover', function (e) {
      e.preventDefault();
      dropZone.classList.add('drag-over');
    });

    dropZone.addEventListener('dragleave', function () {
      dropZone.classList.remove('drag-over');
    });

    dropZone.addEventListener('drop', function (e) {
      e.preventDefault();
      dropZone.classList.remove('drag-over');
      const file = e.dataTransfer.files[0];
      if (file) showFile(file);
    });

    dropZone.addEventListener('click', function (e) {
      if (e.target.tagName !== 'BUTTON') {
        fileInput.click();
      }
    });
  }

  if (fileInput) {
    fileInput.addEventListener('change', function () {
      if (this.files[0]) showFile(this.files[0]);
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', clearFile);
  }

  // Intercept form submit to attach the file and show progress
  if (uploadForm) {
    uploadForm.addEventListener('submit', function (e) {
      if (!selectedFile) {
        e.preventDefault();
        return;
      }
      // Copy the selected file to the named input
      const namedInput = uploadForm.querySelector('input[name="file"]');
      if (namedInput) {
        const dt = new DataTransfer();
        dt.items.add(selectedFile);
        namedInput.files = dt.files;
      }
      submitBtn.disabled = true;
      if (progressEl) progressEl.classList.remove('d-none');
    });
  }
})();
